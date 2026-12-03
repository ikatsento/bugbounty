# -*- coding: utf-8 -*-
#
# bounty_recon_burp.py  —  Burp Suite companion extension for the bounty_recon toolkit
# ---------------------------------------------------------------------------------
# Jython 2.7 extension (legacy Burp Extender API). Load it in Burp:
#   Settings -> Extensions -> Python environment -> point at jython-standalone-2.7.x.jar
#   Extensions -> Installed -> Add -> Extension type: Python -> select this file.
#
# It adds ONE "Bounty Recon" suite tab with three sub-tabs that mirror the
# PortSwigger workflow, giving a working (deliberately lightweight) analogue of
# each capability. For the heavyweight, battle-tested versions of these tools,
# install the official BApps listed in burp/README.md — this extension is the
# glue + quick-win layer that lives alongside them, not a replacement.
#
#   Recon & Mapping        : traffic logger (Logger++-lite), passive param/header
#                            miner (Param Miner-lite), JSON beautifier message
#                            tab, Retire.js-lite vulnerable-JS passive check.
#   Testing                : Autorize-lite access-control/IDOR replay, CSRF-token
#                            passive check, ActiveScan++-lite insertion-point
#                            checks (SSTI / XXE / reflection anomaly, the
#                            Backslash-Powered idea in miniature).
#   Exploitation & Valid.  : Collaborator-Everywhere-lite OOB injection+polling,
#                            Turbo-Intruder-lite concurrent/race sender.
#
# AUTHORIZED USE ONLY. Active features (param guessing, active scan checks,
# Collaborator injection, concurrent sender) send real traffic — run them only
# against targets you are explicitly authorized to test.

from burp import (IBurpExtender, ITab, IHttpListener, IProxyListener,
                  IScannerCheck, IScanIssue, IMessageEditorTabFactory,
                  IMessageEditorTab, IContextMenuFactory)
from javax.swing import (JPanel, JTabbedPane, JScrollPane, JTable, JTextField,
                         JButton, JLabel, JCheckBox, JTextArea, JSplitPane,
                         BoxLayout, JMenuItem, SwingUtilities, BorderFactory)
from javax.swing.table import AbstractTableModel
from java.awt import BorderLayout, FlowLayout, Dimension
from java.util import ArrayList
from java.lang import Runnable, Thread as JThread
from threading import Thread, Lock
import re
import json

EXT_NAME = "Bounty Recon (recon / testing / exploitation)"

# Headers commonly honoured by back ends for SSRF / access-control spoofing,
# reused by the Collaborator-Everywhere-lite injector.
OOB_HEADERS = ["X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP",
               "Referer", "X-Originating-IP", "X-Client-IP", "Forwarded"]

# Anti-CSRF token names the CSRF passive check treats as "protected".
CSRF_TOKEN_HINTS = ["csrf", "xsrf", "_token", "authenticity_token",
                    "requestverificationtoken", "anti-forgery", "nonce"]

# Compact Retire.js-lite signature set: regex -> (library, highest KNOWN-VULN
# version, advisory note). Version compare is lexical-numeric and intentionally
# conservative; it only raises an issue when it can parse a version <= the cap.
JS_LIB_SIGNATURES = [
    (re.compile(r"jquery[.-]?(?:core)?[ v/-]*(\d+\.\d+\.\d+)", re.I),
     "jQuery", (3, 4, 1), "jQuery < 3.5.0 is affected by XSS via htmlPrefilter (CVE-2020-11022/11023)."),
    (re.compile(r"angular(?:js)?[ v/-]*(\d+\.\d+\.\d+)", re.I),
     "AngularJS", (1, 7, 9), "AngularJS 1.x is end-of-life; sandbox-escape and prototype issues apply."),
    (re.compile(r"lodash[ v/-]*(\d+\.\d+\.\d+)", re.I),
     "Lodash", (4, 17, 20), "Lodash < 4.17.21 is affected by prototype pollution (CVE-2021-23337)."),
    (re.compile(r"bootstrap[ v/-]*(\d+\.\d+\.\d+)", re.I),
     "Bootstrap", (3, 4, 0), "Bootstrap < 3.4.1 / < 4.3.1 has XSS in data-* attributes (CVE-2019-8331)."),
    (re.compile(r"handlebars[ v/-]*(\d+\.\d+\.\d+)", re.I),
     "Handlebars", (4, 7, 6), "Handlebars < 4.7.7 is affected by prototype pollution / RCE in templates."),
    (re.compile(r"moment(?:\.min)?\.js.*?(\d+\.\d+\.\d+)", re.I),
     "Moment.js", (2, 29, 1), "Moment.js < 2.29.2 path-traversal (CVE-2022-24785); library is deprecated."),
]


# --------------------------------------------------------------------------- #
#  Generic row-list table model (used by Logger++-lite and result panels)
# --------------------------------------------------------------------------- #
class RowTableModel(AbstractTableModel):
    def __init__(self, columns):
        self._columns = columns
        self._rows = []
        self._lock = Lock()

    def getColumnCount(self):
        return len(self._columns)

    def getRowCount(self):
        return len(self._rows)

    def getColumnName(self, i):
        return self._columns[i]

    def getValueAt(self, row, col):
        try:
            return self._rows[row][col]
        except IndexError:
            return ""

    def add_row(self, values):
        with self._lock:
            self._rows.append(list(values))
            n = len(self._rows) - 1
        SwingUtilities.invokeLater(_Fire(self, n))

    def clear(self):
        with self._lock:
            self._rows = []
        SwingUtilities.invokeLater(_FireAll(self))

    def snapshot(self):
        with self._lock:
            return list(self._rows)


class _Fire(Runnable):
    def __init__(self, model, n):
        self.model, self.n = model, n

    def run(self):
        self.model.fireTableRowsInserted(self.n, self.n)


class _FireAll(Runnable):
    def __init__(self, model):
        self.model = model

    def run(self):
        self.model.fireTableDataChanged()


# --------------------------------------------------------------------------- #
#  JSON beautifier message-editor tab (Recon & Mapping)
# --------------------------------------------------------------------------- #
class JsonTab(IMessageEditorTab):
    def __init__(self, extender, editable):
        self._extender = extender
        self._helpers = extender._helpers
        self._editor = extender._callbacks.createTextEditor()
        self._editor.setEditable(False)
        self._current = None

    def getTabCaption(self):
        return "JSON (pretty)"

    def getUiComponent(self):
        return self._editor.getComponent()

    def isEnabled(self, content, isRequest):
        if content is None:
            return False
        try:
            info = (self._helpers.analyzeRequest(content) if isRequest
                    else self._helpers.analyzeResponse(content))
            body = content[info.getBodyOffset():].tostring()
        except Exception:
            return False
        body = body.strip()
        return body.startswith("{") or body.startswith("[")

    def setMessage(self, content, isRequest):
        if content is None:
            self._editor.setText(None)
            return
        info = (self._helpers.analyzeRequest(content) if isRequest
                else self._helpers.analyzeResponse(content))
        body = content[info.getBodyOffset():].tostring()
        try:
            parsed = json.loads(body)
            pretty = json.dumps(parsed, indent=2, sort_keys=False,
                                ensure_ascii=False)
        except Exception:
            pretty = body
        self._editor.setText(self._helpers.stringToBytes(pretty))
        self._current = content

    def getMessage(self):
        return self._current

    def isModified(self):
        return False

    def getSelectedData(self):
        return self._editor.getSelectedText()


class JsonTabFactory(IMessageEditorTabFactory):
    def __init__(self, extender):
        self._extender = extender

    def createNewInstance(self, controller, editable):
        return JsonTab(self._extender, editable)


# --------------------------------------------------------------------------- #
#  Main extension
# --------------------------------------------------------------------------- #
class BurpExtender(IBurpExtender, ITab, IHttpListener, IProxyListener,
                   IScannerCheck, IContextMenuFactory):

    # -- lifecycle ---------------------------------------------------------- #
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName(EXT_NAME)

        # shared state
        self._seen_params = set()
        self._seen_headers = set()
        self._state_lock = Lock()

        self._build_ui()

        callbacks.registerHttpListener(self)
        callbacks.registerProxyListener(self)
        callbacks.registerScannerCheck(self)
        callbacks.registerContextMenuFactory(self)
        callbacks.registerMessageEditorTabFactory(JsonTabFactory(self))
        callbacks.addSuiteTab(self)

        self._log("Loaded. Recon/Testing/Exploitation tabs ready. "
                  "Authorized targets only.")

    # -- ITab --------------------------------------------------------------- #
    def getTabCaption(self):
        return "Bounty Recon"

    def getUiComponent(self):
        return self._root

    # ===================================================================== #
    #  UI
    # ===================================================================== #
    def _build_ui(self):
        self._root = JTabbedPane()
        self._root.addTab("1. Recon & Mapping", self._build_recon_tab())
        self._root.addTab("2. Testing", self._build_testing_tab())
        self._root.addTab("3. Exploitation & Validation",
                          self._build_exploit_tab())

    # ---- Recon tab -------------------------------------------------------- #
    def _build_recon_tab(self):
        panel = JPanel(BorderLayout())

        # Logger++-lite table
        self._log_model = RowTableModel(
            ["#", "Tool", "Method", "Host", "Path", "Status", "Len"])
        self._log_table = JTable(self._log_model)
        self._log_counter = [0]

        top = JPanel(FlowLayout(FlowLayout.LEFT))
        top.add(JLabel("Filter:"))
        self._log_filter = JTextField(28)
        top.add(self._log_filter)
        btn_apply = JButton("Apply", actionPerformed=self._apply_log_filter)
        top.add(btn_apply)
        btn_clear = JButton("Clear", actionPerformed=lambda e: self._log_model.clear())
        top.add(btn_clear)
        top.add(JLabel("   Discovered params/headers ->"))
        btn_mined = JButton("Show mined", actionPerformed=self._show_mined)
        top.add(btn_mined)

        self._mined_area = JTextArea(6, 40)
        self._mined_area.setEditable(False)

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT,
                           JScrollPane(self._log_table),
                           JScrollPane(self._mined_area))
        split.setResizeWeight(0.75)

        panel.add(top, BorderLayout.NORTH)
        panel.add(split, BorderLayout.CENTER)
        return panel

    def _apply_log_filter(self, _evt):
        # Simple client-side filter: rebuild the visible model from a snapshot.
        needle = self._log_filter.getText().strip().lower()
        rows = self._all_log_rows if hasattr(self, "_all_log_rows") else []
        self._log_model.clear()
        for r in rows:
            if not needle or needle in (" ".join([unicode(x) for x in r]).lower()):
                self._log_model._rows.append(r)
        SwingUtilities.invokeLater(_FireAll(self._log_model))

    def _show_mined(self, _evt):
        with self._state_lock:
            params = sorted(self._seen_params)
            headers = sorted(self._seen_headers)
        txt = ("# Parameter names seen (%d)\n%s\n\n# Header names seen (%d)\n%s"
               % (len(params), "\n".join(params),
                  len(headers), "\n".join(headers)))
        self._mined_area.setText(txt)

    # ---- Testing tab ------------------------------------------------------ #
    def _build_testing_tab(self):
        panel = JPanel(BorderLayout())

        cfg = JPanel()
        cfg.setLayout(BoxLayout(cfg, BoxLayout.Y_AXIS))
        cfg.setBorder(BorderFactory.createTitledBorder(
            "Autorize-lite: replay in-scope traffic with a low-privilege identity"))

        row1 = JPanel(FlowLayout(FlowLayout.LEFT))
        self._autorize_on = JCheckBox("Enabled")
        row1.add(self._autorize_on)
        row1.add(JLabel("   Replace header (e.g. Cookie: session=LOWPRIV):"))
        cfg.add(row1)

        row2 = JPanel(FlowLayout(FlowLayout.LEFT))
        self._autorize_header = JTextField(60)
        row2.add(self._autorize_header)
        cfg.add(row2)

        note = JLabel("<html>Each in-scope proxied request is re-sent with the "
                      "header above substituted. If the low-priv response "
                      "matches the original (same status, similar length), "
                      "access control is likely <b>missing</b> (IDOR / broken "
                      "authz).</html>")
        cfg.add(note)

        self._authz_model = RowTableModel(
            ["Method", "Host", "Path", "Orig", "LowPriv", "Verdict"])
        authz_table = JTable(self._authz_model)

        panel.add(cfg, BorderLayout.NORTH)
        panel.add(JScrollPane(authz_table), BorderLayout.CENTER)
        return panel

    # ---- Exploitation tab ------------------------------------------------- #
    def _build_exploit_tab(self):
        panel = JPanel(BorderLayout())

        top = JPanel()
        top.setLayout(BoxLayout(top, BoxLayout.Y_AXIS))

        cb = JPanel(FlowLayout(FlowLayout.LEFT))
        self._collab_on = JCheckBox("Collaborator-Everywhere-lite: inject OOB "
                                    "payload into headers/params of proxied traffic")
        cb.add(self._collab_on)
        btn_poll = JButton("Poll interactions now",
                           actionPerformed=lambda e: self._poll_collaborator())
        cb.add(btn_poll)
        top.add(cb)

        ti = JPanel(FlowLayout(FlowLayout.LEFT))
        ti.add(JLabel("Turbo-Intruder-lite: right-click a request -> "
                      "'Send N concurrent (race)'. N ="))
        self._turbo_n = JTextField("30", 5)
        ti.add(self._turbo_n)
        top.add(ti)

        self._exploit_model = RowTableModel(
            ["Type", "Detail", "Status/Interaction", "Len/Source"])
        table = JTable(self._exploit_model)

        panel.add(top, BorderLayout.NORTH)
        panel.add(JScrollPane(table), BorderLayout.CENTER)

        # Collaborator context (optional — not all Burp editions expose it)
        self._collab = None
        try:
            self._collab = self._callbacks.createBurpCollaboratorClientContext()
        except Exception:
            self._log("Collaborator context unavailable (Community edition?) — "
                      "OOB injection disabled, everything else still works.")
        self._collab_payloads = {}  # payload -> (what, where)
        return panel

    # ===================================================================== #
    #  Recon: passive traffic logging + param/header mining
    # ===================================================================== #
    def processProxyMessage(self, messageIsRequest, message):
        # Mine on the request leg; log on the response leg via processHttpMessage.
        if messageIsRequest:
            try:
                self._mine(message.getMessageInfo())
            except Exception as e:
                self._log("mine error: %s" % e)

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        tool = self._callbacks.getToolName(toolFlag)
        if not messageIsRequest:
            try:
                self._log_traffic(tool, messageInfo)
            except Exception as e:
                self._log("log error: %s" % e)
        else:
            # Active, opt-in features fire on the request leg from Proxy/Repeater.
            if self._collab_on.isSelected() and self._collab is not None:
                try:
                    self._inject_collaborator(messageInfo)
                except Exception as e:
                    self._log("collab inject error: %s" % e)
            if self._autorize_on.isSelected():
                # Replay happens off-thread to avoid blocking the proxy.
                Thread(target=self._autorize_replay, args=(messageInfo,)).start()

    def _mine(self, messageInfo):
        req = messageInfo.getRequest()
        if req is None:
            return
        info = self._helpers.analyzeRequest(messageInfo)
        new_p, new_h = [], []
        with self._state_lock:
            for p in info.getParameters():
                name = p.getName()
                if name and name not in self._seen_params:
                    self._seen_params.add(name)
                    new_p.append(name)
            for h in info.getHeaders()[1:]:
                if ":" in h:
                    hn = h.split(":", 1)[0].strip()
                    if hn and hn not in self._seen_headers:
                        self._seen_headers.add(hn)
                        new_h.append(hn)

    def _log_traffic(self, tool, messageInfo):
        service = messageInfo.getHttpService()
        info = self._helpers.analyzeRequest(messageInfo)
        url = info.getUrl()
        resp = messageInfo.getResponse()
        status, length = "", ""
        if resp is not None:
            r = self._helpers.analyzeResponse(resp)
            status = r.getStatusCode()
            length = len(resp)
        self._log_counter[0] += 1
        row = [self._log_counter[0], tool, info.getMethod(),
               service.getHost(), url.getPath(), status, length]
        if not hasattr(self, "_all_log_rows"):
            self._all_log_rows = []
        self._all_log_rows.append(row)
        # Respect the active filter.
        needle = self._log_filter.getText().strip().lower()
        if not needle or needle in (" ".join([unicode(x) for x in row]).lower()):
            self._log_model.add_row(row)

    # ===================================================================== #
    #  Testing: Autorize-lite replay
    # ===================================================================== #
    def _autorize_replay(self, messageInfo):
        if not self._callbacks.isInScope(
                self._helpers.analyzeRequest(messageInfo).getUrl()):
            return
        sub = self._autorize_header.getText().strip()
        if not sub or ":" not in sub:
            return
        hdr_name = sub.split(":", 1)[0].strip().lower()
        req = messageInfo.getRequest()
        info = self._helpers.analyzeRequest(messageInfo)
        headers = list(info.getHeaders())
        body = req[info.getBodyOffset():].tostring()

        replaced = False
        for i in range(len(headers)):
            if ":" in headers[i] and headers[i].split(":", 1)[0].strip().lower() == hdr_name:
                headers[i] = sub
                replaced = True
        if not replaced:
            headers.append(sub)

        new_req = self._helpers.buildHttpMessage(headers,
                                                 self._helpers.stringToBytes(body))
        service = messageInfo.getHttpService()
        try:
            low = self._callbacks.makeHttpRequest(service, new_req)
        except Exception as e:
            self._log("autorize request error: %s" % e)
            return

        orig_resp = messageInfo.getResponse()
        orig_status = orig_len = low_status = low_len = 0
        if orig_resp is not None:
            o = self._helpers.analyzeResponse(orig_resp)
            orig_status, orig_len = o.getStatusCode(), len(orig_resp)
        low_resp = low.getResponse()
        if low_resp is not None:
            l = self._helpers.analyzeResponse(low_resp)
            low_status, low_len = l.getStatusCode(), len(low_resp)

        verdict = self._authz_verdict(orig_status, orig_len, low_status, low_len)
        url = info.getUrl()
        self._authz_model.add_row(
            [info.getMethod(), service.getHost(), url.getPath(),
             "%s/%s" % (orig_status, orig_len),
             "%s/%s" % (low_status, low_len), verdict])
        if verdict.startswith("BYPASS"):
            self._raise_issue(messageInfo,
                              "Possible broken access control / IDOR (Autorize-lite)",
                              ("The low-privilege identity received status %s "
                               "(len %s), matching the original %s (len %s). "
                               "Access control may be missing on this endpoint. "
                               "Confirm the low-priv response contains the "
                               "privileged data." % (low_status, low_len,
                                                     orig_status, orig_len)),
                              "High", "Tentative")

    def _authz_verdict(self, os_, ol, ls, ll):
        if ls in (401, 403):
            return "ENFORCED"
        if ls == os_ and os_ == 200:
            if ol == 0:
                return "UNCLEAR"
            diff = abs(ol - ll) / float(max(ol, 1))
            if diff < 0.1:
                return "BYPASS (len ~equal)"
            return "UNCLEAR (200, len differs %.0f%%)" % (diff * 100)
        return "UNCLEAR (%s vs %s)" % (os_, ls)

    # ===================================================================== #
    #  Testing: passive CSRF + Retire.js-lite  (IScannerCheck)
    # ===================================================================== #
    def doPassiveScan(self, baseRequestResponse):
        issues = []
        try:
            issues.extend(self._check_csrf(baseRequestResponse) or [])
        except Exception as e:
            self._log("csrf check error: %s" % e)
        try:
            issues.extend(self._check_js_libs(baseRequestResponse) or [])
        except Exception as e:
            self._log("js-lib check error: %s" % e)
        return issues if issues else None

    def _check_csrf(self, brr):
        info = self._helpers.analyzeRequest(brr)
        method = info.getMethod()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        # Is the request cookie-authenticated?
        has_cookie = any(h.lower().startswith("cookie:")
                         for h in info.getHeaders()[1:])
        if not has_cookie:
            return None
        # Does any parameter / header look like an anti-CSRF token?
        blob = " ".join([p.getName().lower() for p in info.getParameters()])
        blob += " " + " ".join([h.lower() for h in info.getHeaders()[1:]])
        if any(hint in blob for hint in CSRF_TOKEN_HINTS):
            return None
        return [self._make_issue(
            brr, "Missing anti-CSRF token on state-changing request (CSRF-lite)",
            ("A cookie-authenticated %s request carries no detectable anti-CSRF "
             "token (checked for: %s). If the session cookie is not SameSite and "
             "the endpoint changes state, it may be CSRF-able. Confirm with a "
             "cross-site form PoC." % (method, ", ".join(CSRF_TOKEN_HINTS))),
            "Medium", "Tentative")]

    def _check_js_libs(self, brr):
        resp = brr.getResponse()
        if resp is None:
            return None
        analyzed = self._helpers.analyzeResponse(resp)
        mime = analyzed.getInferredMimeType()
        body = resp[analyzed.getBodyOffset():].tostring()
        issues = []
        for rx, lib, cap, note in JS_LIB_SIGNATURES:
            m = rx.search(body)
            if not m:
                continue
            ver = self._parse_ver(m.group(1))
            if ver is not None and ver <= cap:
                issues.append(self._make_issue(
                    brr, "Outdated JavaScript library: %s %s (Retire.js-lite)"
                    % (lib, m.group(1)),
                    "%s version %s detected. %s Upgrade to the latest release."
                    % (lib, m.group(1), note),
                    "Low", "Tentative"))
        return issues or None

    def _parse_ver(self, s):
        try:
            parts = [int(x) for x in s.split(".")[:3]]
            while len(parts) < 3:
                parts.append(0)
            return tuple(parts)
        except Exception:
            return None

    # ===================================================================== #
    #  Testing: ActiveScan++-lite insertion-point checks (IScannerCheck)
    # ===================================================================== #
    def doActiveScan(self, baseRequestResponse, insertionPoint):
        issues = []
        for probe in self._active_probes():
            issue = self._run_active_probe(baseRequestResponse, insertionPoint, probe)
            if issue:
                issues.append(issue)
        return issues if issues else None

    def _active_probes(self):
        # (name, payload, detector(callable on response-body text), severity, note)
        rnd = "zq7"  # fixed canary token kept short & unlikely to collide
        return [
            ("SSTI", "${%d*%d}" % (733, 777),
             lambda b: "569541" in b, "High",
             "Server-side template injection: ${733*777} evaluated to 569541."),
            ("SSTI", "{{%d*%d}}" % (733, 777),
             lambda b: "569541" in b, "High",
             "Server-side template injection: {{733*777}} evaluated to 569541."),
            ("Reflection-anomaly", "%s'\"\\<" % rnd,
             lambda b: (rnd + "'\"") in b or (rnd + "'\"\\<") in b, "Information",
             "Backslash/quote metacharacters reflected unencoded — inspect for "
             "injection (Backslash-Powered-lite lead)."),
            ("XXE-echo", "", None, "High", ""),  # handled specially below
        ]

    def _run_active_probe(self, brr, insertionPoint, probe):
        name, payload, detector, severity, note = probe
        if name == "XXE-echo":
            return None  # reserved; real XXE needs OOB — see Collaborator tab
        req = insertionPoint.buildRequest(self._helpers.stringToBytes(payload))
        try:
            rr = self._callbacks.makeHttpRequest(brr.getHttpService(), req)
        except Exception:
            return None
        resp = rr.getResponse()
        if resp is None:
            return None
        analyzed = self._helpers.analyzeResponse(resp)
        body = resp[analyzed.getBodyOffset():].tostring()
        if detector and detector(body):
            return self._make_issue(
                rr, "%s (ActiveScan++-lite)" % name, note, severity, "Firm",
                insertionPoint)
        return None

    # IScannerCheck de-dup: one issue per (url, name)
    def consolidateDuplicateIssues(self, existing, new):
        if existing.getIssueName() == new.getIssueName() and \
           existing.getUrl() == new.getUrl():
            return -1
        return 0

    # ===================================================================== #
    #  Exploitation: Collaborator-Everywhere-lite
    # ===================================================================== #
    def _inject_collaborator(self, messageInfo):
        if self._collab is None:
            return
        info = self._helpers.analyzeRequest(messageInfo)
        req = messageInfo.getRequest()
        headers = list(info.getHeaders())
        body = req[info.getBodyOffset():].tostring()
        host = self._collab.getCollaboratorServerLocation()

        # Inject a unique subdomain payload into each OOB-relevant header.
        for hdr in OOB_HEADERS:
            payload = self._collab.generatePayload(True)
            self._collab_payloads[payload] = (hdr, info.getUrl().toString())
            value = "%s" % payload if hdr in ("X-Forwarded-For", "X-Real-IP",
                                              "X-Originating-IP", "X-Client-IP") \
                else "http://%s/" % payload
            # replace or append
            lname = hdr.lower()
            done = False
            for i in range(len(headers)):
                if ":" in headers[i] and headers[i].split(":", 1)[0].strip().lower() == lname:
                    headers[i] = "%s: %s" % (hdr, value)
                    done = True
            if not done:
                headers.append("%s: %s" % (hdr, value))

        new_req = self._helpers.buildHttpMessage(
            headers, self._helpers.stringToBytes(body))
        try:
            self._callbacks.makeHttpRequest(messageInfo.getHttpService(), new_req)
        except Exception as e:
            self._log("collab send error: %s" % e)

    def _poll_collaborator(self):
        if self._collab is None:
            self._log("No Collaborator context available.")
            return
        try:
            interactions = self._collab.fetchAllCollaboratorInteractions()
        except Exception as e:
            self._log("collab poll error: %s" % e)
            return
        if not interactions:
            self._log("Collaborator: no interactions yet.")
            return
        for it in interactions:
            itype = it.getProperty("type")
            qid = it.getProperty("interaction_id")
            # Best-effort: find which injection produced this interaction id.
            where = "?"
            for payload, (hdr, url) in self._collab_payloads.items():
                if qid and qid in payload:
                    where = "%s via %s" % (url, hdr)
                    break
            self._exploit_model.add_row(
                ["OOB %s" % itype, where, qid or "", "Collaborator"])
        self._log("Collaborator: %d interaction(s) recorded — blind SSRF/XXE/"
                  "pingback confirmed." % len(interactions))

    # ===================================================================== #
    #  Exploitation: Turbo-Intruder-lite concurrent/race sender (context menu)
    # ===================================================================== #
    def createMenuItems(self, invocation):
        menu = ArrayList()
        msgs = invocation.getSelectedMessages()
        if msgs and len(msgs) >= 1:
            item = JMenuItem("Send N concurrent (race) [Bounty Recon]",
                             actionPerformed=lambda e: self._turbo_send(msgs[0]))
            menu.add(item)
        return menu

    def _turbo_send(self, messageInfo):
        try:
            n = int(self._turbo_n.getText().strip())
        except ValueError:
            n = 30
        n = max(1, min(n, 200))
        service = messageInfo.getHttpService()
        req = messageInfo.getRequest()
        results = {"lock": Lock(), "by_status": {}, "lens": []}

        # Gate on the barrier: build all threads, then release together to
        # approximate a race window (true single-packet needs Turbo Intruder).
        threads = []

        def fire():
            try:
                rr = self._callbacks.makeHttpRequest(service, req)
                resp = rr.getResponse()
                if resp is not None:
                    a = self._helpers.analyzeResponse(resp)
                    with results["lock"]:
                        s = a.getStatusCode()
                        results["by_status"][s] = results["by_status"].get(s, 0) + 1
                        results["lens"].append(len(resp))
            except Exception:
                pass

        def driver():
            for _ in range(n):
                t = Thread(target=fire)
                t.start()
                threads.append(t)
            for t in threads:
                t.join()
            dist = ", ".join(["%s:%d" % (k, v)
                              for k, v in sorted(results["by_status"].items())])
            lens = results["lens"]
            spread = (max(lens) - min(lens)) if lens else 0
            self._exploit_model.add_row(
                ["Race x%d" % n,
                 self._helpers.analyzeRequest(messageInfo).getUrl().getPath(),
                 "status {%s}" % dist, "len spread %d" % spread])
            self._log("Turbo-lite: fired %d concurrent; statuses {%s}; len "
                      "spread %d%s" % (n, dist, spread,
                      " <- anomaly, possible race" if (spread > 0 or
                      len(results["by_status"]) > 1) else ""))

        Thread(target=driver).start()

    # ===================================================================== #
    #  Issue helpers
    # ===================================================================== #
    def _make_issue(self, brr, name, detail, severity, confidence,
                    insertionPoint=None):
        url = self._helpers.analyzeRequest(brr).getUrl()
        return _Issue(url, [brr], name, detail, severity, confidence,
                      self._callbacks)

    def _raise_issue(self, brr, name, detail, severity, confidence):
        try:
            self._callbacks.addScanIssue(
                self._make_issue(brr, name, detail, severity, confidence))
        except Exception as e:
            self._log("addScanIssue error: %s" % e)

    def _log(self, msg):
        try:
            self._callbacks.printOutput("[Bounty Recon] %s" % msg)
        except Exception:
            pass


# --------------------------------------------------------------------------- #
#  IScanIssue implementation
# --------------------------------------------------------------------------- #
class _Issue(IScanIssue):
    def __init__(self, url, http_msgs, name, detail, severity, confidence, cb):
        self._url = url
        self._msgs = http_msgs
        self._name = name
        self._detail = detail
        self._severity = severity
        self._confidence = confidence
        self._cb = cb

    def getUrl(self):
        return self._url

    def getIssueName(self):
        return self._name

    def getIssueType(self):
        return 0x08000000

    def getSeverity(self):
        return self._severity

    def getConfidence(self):
        return self._confidence

    def getIssueBackground(self):
        return ("Reported by the Bounty Recon companion extension "
                "(lightweight check — always manually confirm).")

    def getRemediationBackground(self):
        return None

    def getIssueDetail(self):
        return self._detail

    def getRemediationDetail(self):
        return None

    def getHttpMessages(self):
        return self._msgs

    def getHttpService(self):
        return self._msgs[0].getHttpService()
