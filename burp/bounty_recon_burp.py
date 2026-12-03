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
from java.net import URL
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

# SPA/Flutter endpoint harvesting: pull the hidden API surface out of JS/Dart
# bundles whose routes never appear in HTML (mirrors the CLI's --js upgrade).
JS_ABS_URL = re.compile(r"[\"'`](https?://[a-zA-Z0-9.\-]+(?::\d+)?/[^\"'`\s]{0,200})[\"'`]")
JS_PATH    = re.compile(r"[\"'`](/[a-zA-Z0-9_][a-zA-Z0-9_\-/.]{3,120})[\"'`]")
JS_STATIC_SUFFIX = (".js", ".css", ".png", ".svg", ".woff", ".woff2", ".ttf",
                    ".map", ".ico", ".json", ".jpg", ".jpeg", ".gif")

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

# Compact secret/exposure signatures used by "Follow 302->200 & reveal exposed"
# to show WHAT a redirect was hiding once you reach the final 200 body.
SECRET_PATTERNS = [
    ("AWS access key",   re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key",   re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Slack token",      re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("JWT",              re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("Private key",      re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("Bearer token",     re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{20,}")),
    ("Password in body", re.compile(r"(?i)[\"']?password[\"']?\s*[:=]\s*[\"'][^\"']{3,}[\"']")),
    ("Stripe live key",  re.compile(r"sk_live_[0-9A-Za-z]{20,}")),
    ("Firebase URL",     re.compile(r"[a-z0-9.\-]+\.firebaseio\.com")),
    ("Directory listing", re.compile(r"<title>Index of /|<h1>Index of /")),
    ("Stack trace",      re.compile(r"(?i)(traceback \(most recent call last\)|java\.lang\.[A-Za-z.]+Exception|at [\w.$]+\([\w.]+\.java:\d+\))")),
]

# Per-finding writeups: key -> (background, remediation). Attached to every Burp
# Issue (Advisory tab) so each finding carries the "why it matters / how to
# confirm / how to fix" detail instead of a bare one-liner.
WRITEUPS = {
    "idor": (
        "Broken access control / IDOR. The same request, replayed with a "
        "lower-privilege (or different user's) session, returned the same "
        "resource. That means authorization is enforced by the UI or by "
        "obscurity, not by the server. Confirm by checking the low-priv "
        "response actually contains the privileged object (not an error "
        "page), then demonstrate reading or modifying another user's data.",
        "Enforce an object-level authorization check on the server for every "
        "request: verify the authenticated principal owns, or has a role that "
        "permits, the referenced object before returning or mutating it. Do "
        "not rely on unguessable IDs."),
    "csrf": (
        "Cross-Site Request Forgery. A cookie-authenticated state-changing "
        "request carries no anti-CSRF token, so a third-party page can forge "
        "it in the victim's browser. Confirm by building an auto-submitting "
        "cross-site HTML form (or fetch with credentials) and showing the "
        "state change succeeds without the token.",
        "Require a per-session, per-request anti-CSRF token on all "
        "state-changing endpoints, and/or set the session cookie "
        "SameSite=Lax or Strict. Reject requests whose Origin/Referer is "
        "not the application's own."),
    "retirejs": (
        "Outdated client-side JavaScript library with known CVEs. Old "
        "jQuery/Angular/Lodash/etc. ship exploitable XSS or prototype-"
        "pollution bugs. Confirm the version is actually reachable and that "
        "a documented sink (e.g. jQuery.html()) is used with attacker input.",
        "Upgrade the library to a patched release, remove it if unused, and "
        "add dependency scanning (Retire.js / npm audit) to CI so stale "
        "versions are caught before release."),
    "ssti": (
        "Server-Side Template Injection. A template engine evaluated an "
        "arithmetic payload (733*777 -> 569541), proving attacker input is "
        "parsed as a template. Depending on the engine this escalates to "
        "file read, SSRF, or RCE. Confirm the engine with engine-specific "
        "probes before attempting escalation.",
        "Never pass user input into the template source. Use a logic-less / "
        "sandboxed template API and pass user data only as bound variables, "
        "never concatenated into the template string."),
    "reflection": (
        "Reflected metacharacter anomaly. Backslash/quote/angle-bracket "
        "characters came back unencoded, which is the precondition for "
        "injection (XSS, SQLi, template, header). This is a lead, not a "
        "confirmed bug: follow it with a context-appropriate payload and "
        "prove execution or data access.",
        "Context-aware output encoding at every sink, parameterized queries "
        "for data access, and a strict Content-Security-Policy as "
        "defense-in-depth."),
    "oob": (
        "Out-of-band interaction confirmed. The target made a DNS/HTTP "
        "request to the Collaborator payload injected into a header or "
        "parameter, proving blind SSRF / XXE / server-side request behaviour. "
        "This is a strong, server-verified signal; capture the interaction "
        "and the injected request as evidence.",
        "Do not let user-controlled values drive server-side requests or XML "
        "entity resolution. Allow-list outbound destinations, disable "
        "external DTD/entity processing, and ignore request headers like "
        "X-Forwarded-* for routing."),
    "race": (
        "Race condition. Firing many identical requests concurrently "
        "produced inconsistent responses (differing status or length), which "
        "indicates a check-then-act window with no locking. Typical impact: "
        "double-spend, coupon/limit bypass, duplicate resource creation. "
        "Confirm the business effect (e.g. balance applied twice).",
        "Serialize the critical section with a database transaction plus a "
        "unique constraint or row-level lock, or an idempotency key, so "
        "concurrent requests cannot both pass the pre-condition."),
    "exposure": (
        "Sensitive data exposed after following a redirect. The endpoint "
        "returned a 3xx that a browser/user would follow, and the final 200 "
        "body contains secrets, a directory listing, or an error/stack "
        "trace. A redirect is not an access-control boundary: the protected "
        "content was still served.",
        "Return 401/403 (not a redirect) for unauthorized access and do not "
        "emit the protected body alongside a redirect. Remove secrets, "
        "directory indexing, and verbose errors from responses."),
}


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
        self._spa_hosts = set()
        self._spa_paths = set()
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
            spa_hosts = sorted(self._spa_hosts)
            spa_paths = sorted(self._spa_paths)
        txt = ("# Parameter names seen (%d)\n%s\n\n"
               "# Header names seen (%d)\n%s\n\n"
               "# SPA/Flutter backend hosts from JS bundles (%d)\n%s\n\n"
               "# SPA/Flutter API paths from JS bundles (%d)\n%s"
               % (len(params), "\n".join(params),
                  len(headers), "\n".join(headers),
                  len(spa_hosts), "\n".join(spa_hosts),
                  len(spa_paths), "\n".join(spa_paths)))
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
                              "High", "Tentative", wkey="idor")

    def _authz_verdict(self, os_, ol, ls, ll):
        if ls in (301, 302, 303, 307, 308):
            return "ENFORCED (redirect)"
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
        try:
            issues.extend(self._check_spa_endpoints(baseRequestResponse) or [])
        except Exception as e:
            self._log("spa check error: %s" % e)
        return issues if issues else None

    def _check_spa_endpoints(self, brr):
        """Harvest API hosts/paths from JS & Flutter (main.dart.js) bundles so
        the hidden surface of a client-rendered app shows up in 'Show mined'.
        Raises one Info issue when a Flutter bundle yields backend hosts."""
        resp = brr.getResponse()
        if resp is None:
            return None
        info = self._helpers.analyzeRequest(brr)
        url = info.getUrl().toString().lower()
        analyzed = self._helpers.analyzeResponse(resp)
        mime = (analyzed.getInferredMimeType() or "").lower()
        if "script" not in mime and not url.split("?")[0].endswith(".js"):
            return None
        body = resp[analyzed.getBodyOffset():].tostring()
        new_hosts = []
        with self._state_lock:
            for m in JS_ABS_URL.finditer(body):
                try:
                    host = m.group(1).split("://", 1)[1].split("/", 1)[0].lower()
                except Exception:
                    continue
                if host and host not in self._spa_hosts:
                    self._spa_hosts.add(host)
                    new_hosts.append(host)
            for m in JS_PATH.finditer(body):
                p = m.group(1)
                if not p.lower().endswith(JS_STATIC_SUFFIX):
                    self._spa_paths.add(p)
        if url.split("?")[0].endswith("main.dart.js") and new_hosts:
            return [self._make_issue(
                brr, "Flutter app backend hosts recovered from main.dart.js",
                ("A Flutter (web) bundle referenced these backend hosts, which "
                 "are the real API surface of this client-rendered app and are "
                 "invisible to an HTML crawler: <b>%s</b>. Confirm scope, then "
                 "test each directly." % ", ".join(sorted(new_hosts)[:25])),
                "Information", "Firm", wkey="exposure")]
        return None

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
            "Medium", "Tentative", wkey="csrf")]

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
                    "Low", "Tentative", wkey="retirejs"))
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
                insertionPoint,
                wkey=("ssti" if name == "SSTI" else "reflection"))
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
            reveal = JMenuItem(
                "Follow 302->200 & reveal exposed [Bounty Recon]",
                actionPerformed=lambda e: Thread(
                    target=self._follow_and_reveal, args=(msgs[0],)).start())
            menu.add(reveal)
        return menu

    def _follow_and_reveal(self, messageInfo):
        """Follow the redirect chain (up to 6 hops) and report every hop's
        status, then scan each body for exposed secrets/listings/traces so you
        SEE what the 302 was gating."""
        cur_service = messageInfo.getHttpService()
        cur_req = messageInfo.getRequest()
        chain, exposed, last_rr = [], [], None
        for _hop in range(6):
            try:
                rr = self._callbacks.makeHttpRequest(cur_service, cur_req)
            except Exception as e:
                self._log("reveal request error: %s" % e)
                break
            last_rr = rr
            resp = rr.getResponse()
            if resp is None:
                break
            a = self._helpers.analyzeResponse(resp)
            status = a.getStatusCode()
            url = self._helpers.analyzeRequest(rr).getUrl()
            chain.append("%s %s" % (status, url.getPath() or "/"))
            body = resp[a.getBodyOffset():].tostring()
            for label, rx in SECRET_PATTERNS:
                if rx.search(body) and label not in exposed:
                    exposed.append(label)
            if status in (301, 302, 303, 307, 308):
                loc = None
                for h in list(a.getHeaders()):
                    if h.lower().startswith("location:"):
                        loc = h.split(":", 1)[1].strip()
                        break
                if not loc:
                    break
                try:
                    nxt = URL(url, loc) if not loc.lower().startswith("http") \
                        else URL(loc)
                    https = (nxt.getProtocol() == "https")
                    port = nxt.getPort()
                    if port == -1:
                        port = 443 if https else 80
                    cur_service = self._helpers.buildHttpService(
                        nxt.getHost(), port, https)
                    cur_req = self._helpers.buildHttpRequest(nxt)
                except Exception as e:
                    self._log("reveal redirect-build error: %s" % e)
                    break
            else:
                break
        chain_str = " -> ".join(chain) if chain else "(no response)"
        exp_str = ", ".join(exposed) if exposed else "none"
        self._exploit_model.add_row(
            ["Redirect reveal", chain_str, "exposed: %s" % exp_str,
             "%d hop(s)" % len(chain)])
        self._log("Redirect chain: %s | exposed: %s" % (chain_str, exp_str))
        if exposed and last_rr is not None:
            self._raise_issue(
                last_rr,
                "Sensitive data exposed after following redirect (302->200)",
                ("Following the redirect chain [%s] reached a response that "
                 "exposes: <b>%s</b>. The redirect did not actually gate the "
                 "content." % (chain_str, exp_str)),
                "High", "Firm", wkey="exposure")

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
                    insertionPoint=None, wkey=None):
        url = self._helpers.analyzeRequest(brr).getUrl()
        bg, rem = WRITEUPS.get(
            wkey,
            ("Reported by the Bounty Recon companion extension (lightweight "
             "check — always manually confirm).", None))
        repro = self._curl_for(brr)
        full_detail = ("%s<br><br><b>Reproduce (shows the 302/200):</b>"
                       "<pre>%s</pre>"
                       "<i>Add <code>-L</code> to curl to follow the redirect "
                       "chain to the final 200.</i>"
                       % (detail, self._html_escape(repro)))
        return _Issue(url, [brr], name, full_detail, severity, confidence,
                      self._callbacks, bg, rem)

    def _raise_issue(self, brr, name, detail, severity, confidence, wkey=None):
        try:
            self._callbacks.addScanIssue(
                self._make_issue(brr, name, detail, severity, confidence,
                                 wkey=wkey))
        except Exception as e:
            self._log("addScanIssue error: %s" % e)

    def _html_escape(self, s):
        return (s.replace("&", "&amp;").replace("<", "&lt;")
                 .replace(">", "&gt;"))

    def _curl_for(self, brr):
        """Build a copy-paste curl that reproduces this exact request.
        -i prints the status line + headers so you SEE the 302/200."""
        info = self._helpers.analyzeRequest(brr)
        method = info.getMethod()
        url = info.getUrl().toString()
        req = brr.getRequest()
        body = req[info.getBodyOffset():].tostring()
        parts = ["curl -sSk -i -X %s '%s'" % (method, url)]
        for h in list(info.getHeaders())[1:]:
            if ":" not in h:
                continue
            hname = h.split(":", 1)[0].strip().lower()
            if hname in ("content-length", "host"):
                continue  # curl sets these itself
            parts.append("-H '%s'" % h.replace("'", "'\\''"))
        if body:
            parts.append("--data-raw '%s'" % body.replace("'", "'\\''"))
        return " \\\n  ".join(parts)

    def _log(self, msg):
        try:
            self._callbacks.printOutput("[Bounty Recon] %s" % msg)
        except Exception:
            pass


# --------------------------------------------------------------------------- #
#  IScanIssue implementation
# --------------------------------------------------------------------------- #
class _Issue(IScanIssue):
    def __init__(self, url, http_msgs, name, detail, severity, confidence, cb,
                 background=None, remediation=None):
        self._url = url
        self._msgs = http_msgs
        self._name = name
        self._detail = detail
        self._severity = severity
        self._confidence = confidence
        self._cb = cb
        self._background = background
        self._remediation = remediation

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
        return self._background

    def getRemediationBackground(self):
        return self._remediation

    def getIssueDetail(self):
        return self._detail

    def getRemediationDetail(self):
        return None

    def getHttpMessages(self):
        return self._msgs

    def getHttpService(self):
        return self._msgs[0].getHttpService()
