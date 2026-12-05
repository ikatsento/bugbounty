# SQL Injection Deep Dive — detect, classify, exploit, automate

Payloads: [`../Payloads/sqli.txt`](../Payloads/sqli.txt). This is the decision tree
from "is it injectable?" to "here's the data." Authorized targets only; prefer
read-only proof (version/db name) over dumping real user data.

## Step 1 — detect
Send, in order, and watch for a *differential* (content/error/timing change):
- Breakers: `'` `"` `` ` `` `)` `\` → 500 / SQL error / changed page = candidate.
- Boolean pair: `' AND 1=1-- ` vs `' AND 1=2-- ` → different responses = blind-boolean.
- Arithmetic: `1` vs `1-0` vs `0+1` (numeric contexts).
- Timing (last resort, n≥10): `' AND SLEEP(5)-- ` / `pg_sleep(5)` / `WAITFOR DELAY`.
Test **every** input: query, body, JSON fields, cookies, and headers (XFF, UA,
Referer) — header SQLi is common and under-tested (`sqli.txt`).

## Step 2 — classify the channel
- **In-band / UNION** — results rendered → fastest. Find column count (`ORDER BY n`
  or `UNION SELECT NULL,NULL,...`), find a string-reflecting column, then read.
- **Error-based** — DB errors leak data (`EXTRACTVALUE`, `UPDATEXML`, `CAST`, XMLType).
- **Blind boolean** — only true/false observable → extract char-by-char with
  `SUBSTRING`+conditions.
- **Blind time** — only timing observable → same extraction gated on `SLEEP/IF`.
- **OOB** — DNS/HTTP exfil (`LOAD_FILE`+UNC on MSSQL, `UTL_HTTP`/`UTL_INADDR` on
  Oracle, `xp_dirtree` on MSSQL, `COPY ... PROGRAM` on PostgreSQL) — needs a listener.

## Step 3 — fingerprint the DBMS (dialect matters)
| Tell | DBMS |
|---|---|
| `SLEEP()`, `@@version`, `information_schema`, `/*! */` | MySQL/MariaDB |
| `pg_sleep()`, `::`, `||` concat, `version()` | PostgreSQL |
| `WAITFOR DELAY`, `@@version`, `xp_cmdshell`, `+` concat | MSSQL |
| `DBMS_PIPE.RECEIVE_MESSAGE`, `dual`, `UTL_*`, `||` | Oracle |
| `sqlite_version()`, `||` | SQLite |

## Step 4 — exploit per DBMS (read, then stop)
- Enumerate: `information_schema.tables/columns` (MySQL/PG/MSSQL), `all_tables` (Oracle).
- Prove impact with low-harm reads: `version()`, `current_user`, `database()`, a
  row *count*. Only extract a single non-sensitive record to demonstrate — don't
  mass-dump real PII.
- **Escalate (if in scope):** MSSQL `xp_cmdshell` → RCE; PostgreSQL `COPY ... PROGRAM`
  / large-object → RCE / file write; MySQL `INTO OUTFILE` webshell (needs FILE priv +
  writable webroot); file read via `LOAD_FILE`/`pg_read_file`.

## Step 5 — WAF bypass (if blocked)
Comment injection `SE/**/LECT`, inline version `/*!50000SELECT*/`, case `SeLeCt`,
whitespace alt (`%09`,`%0a`,`/**/`), double-URL-encode `%2527`, scientific notation
`1e0UNION`, keyword concat via `CONCAT(0x..)`. See `waf_bypass.txt`. Also try a
different content-type / parameter pollution so WAF and app disagree.

## Step 6 — second-order & NoSQL/GraphQL
- **Second-order:** your payload is stored, then used unsafely in a *later* query
  (classic `admin'-- ` registration → password reset rewrites the admin row).
- **NoSQL:** operator injection (`nosqli.txt`). **GraphQL args** pass SQLi through
  (`graphql.txt`).

## Automation (after manual confirmation)
`sqlmap -r request.txt --batch --risk=2 --level=5` (point it at a saved request;
use `--technique`, `--dbms`, `--tamper` for WAFs). `ghauri` is a fast alternative.
Keep it in-scope and throttled; sqlmap can be noisy/destructive — avoid `--dump` of
real user tables on production.

## Reporting
Exact parameter + request, injection type, DBMS, and a benign proof (version/db
name/row count). State the maximal impact (data access / RCE) without exfiltrating
real customer data.
