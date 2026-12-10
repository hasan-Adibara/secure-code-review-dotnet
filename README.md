# Secure code review: .NET -- find the oldest utility, read every trust root

Fourteen web.config files. One machineKey, identical in all of them. That single line of XML did more damage than every code-level weakness the application had produced in its lifetime, and none of the fourteen had been reviewed by anyone as a secret. .NET estates run the payroll systems, the internal ERP tools, and the customer-facing portals that nobody is allowed to rewrite, and that mix decides where the review effort belongs. The headline classes -- BinaryFormatter deserialization and ViewState/machineKey abuse -- are old, loud in the guidance, and still alive in production, which tells you something important: in .NET, the age of the pattern correlates with reachability, because old utilities accrete dependencies until half the application routes through them. My review of a .NET codebase is therefore a hunt for the oldest utility class and a map of who calls it.

## Deserialization -- the standing critical class

BinaryFormatter is the headline and it deserves it: it deserializes to arbitrary object graphs, gadget chains in commonly loaded assemblies make it unauthenticated RCE, and Microsoft has formally deprecated it, yet it survives in long-lived internal tools because removal is a compatibility project, not a patch. The full first-pass grep list is wider than the headline:

```
    grep -rnE "BinaryFormatter|NetDataContractSerializer|ObjectStateFormatter|\
      LosFormatter|TypeNameHandling\.(All|Auto|Objects|Arrays)" src/ --include="*.cs"
```

The one that surfaces in modern API code is Json.NET with `TypeNameHandling` set to `All` or `Auto`, which embeds type names in the payload (`"$type": "..."`) and hands the deserializer an injection point; System.Text.Json is safe only where nobody wired a custom converter to do the same thing. Any hit goes into the dynamic verification queue immediately, because a sink without a reachable source is a different finding than one with a request path. There is an organizational layer under the technical one: these calls live in shared utilities written before the guidance existed, and the codebase's dependency on them grew silently. The finding is not "one unsafe call" -- it is an architecture where dangerous primitives became load-bearing, which is why I report the blast radius of the utility, not just the line number.

## ViewState and machineKey when configuration becomes a trust root

For ASP.NET Framework applications, a handful of web.config keys decide an entire finding class, so I read every one I can reach: `machineKey`, `enableViewStateMac`, `viewStateEncryptionMode`, `viewStateUserKey`, and `requestValidationMode`. ViewState with MAC validation disabled is forgeable; signed-but-not-encrypted ViewState leaks internal structure; and a custom machineKey -- especially one copied from a tutorial or shared across applications -- means an attacker who learns it forges ViewState at will, which on a Framework application is usually authenticated-state forgery or code execution through the ViewState deserialization path. Hard-coded machineKey in source is a critical with a two-line exploit. The deeper issue is that machineKey is a secret doing double duty as infrastructure, and secrets-as-infrastructure fail collectively: one leaked key from one application can decrypt or forge state wherever the key was reused. Hosting on a shared farm with a key pasted into every web.config is the pattern I find most often, and it converts one file-read finding into estate-wide forgery. The shape of the offending block is small enough to grep for across every config in the estate:

```
    <system.web>
      <machineKey validationKey="AABBCCDD..." decryptionKey="EEFF0011..."
                  validation="SHA1" decryption="AES" />
    </system.web>
    <!-- identical block found in 14 web.config files across the estate -->
```

## EF Core and the ORM's quiet gaps

Entity Framework parameterizes by default, and that default is why the surviving injection findings are so concentrated. `FromSqlRaw` and `FromSqlInterpolated` with concatenated input, `SqlQuery` on older stacks, dynamic LINQ libraries parsing strings into expression trees, and the classic ORDER BY gap -- sort columns and directions cannot be parameterized and get string-built everywhere -- are the real pass list. I also check `ExecuteSqlRaw` for string interpolation and look at what the codebase does with stored procedures that internally concatenate. What happened here is that the ORM moved the injection surface rather than closing it: the vulnerable lines now look safe, they pass a grep for "query + concatenate", and they survive every checklist-based review. What still catches them is data-flow reading: where does request input become a sort parameter, a filter string, a column name. I have pulled ORDER BY injection out of applications whose scanner reports showed zero SQL findings, because the scanner tests for string-concatenation patterns the ORM already refactored away.

## Crypto misuse: the defaults are rarely the problem, the shortcuts are

.NET makes the modern crypto APIs easy to use correctly and the review therefore focuses on the shortcuts around them. `MD5` and `SHA1` for anything authentication-adjacent, `System.Random` where `RandomNumberGenerator` belongs (tokens, reset codes, OTPs are the usual victims), static IVs or ECB mode chosen "for testability", and keys committed to source or config -- `appsettings.json` is where I look first, along with connection strings that carry integrated-security assumptions that break in deployment. Password handling has its own fingerprints: fast hashes where PBKDF2/Argon2 belongs, and salt stored as a constant. The subtle class is ciphertext-oracle structure: error messages that distinguish padding failure from decryption success (the padding-exception path) turn into decryptors over time. Crypto findings rarely break on day one -- they break when an adjacent primitive (a verbose error, a leaked key, a brute-forceable token space) gives the attacker a lever. Reviewing crypto in isolation misses this; I review it as part of the system's failure modes. The practical checklist is short: enumerate every token the system generates, ask what entropy backs it, and then ask what the adjacent error messages reveal about it.

## Parser differentials and the verification habit

Framework-era routing still carries parser differentials: the path IIS normalizes is not always the path ASP.NET sees, request-validation bypasses via encoding and content-type tricks persist, and a route that normalizes differently in the two layers is an auth bypass waiting for a boundary condition. My closing discipline is dynamic verification: every static finding gets proved against a running instance or explicitly downgraded to a weakness observation with the gap stated. A deserialization sink with no reachable source is a hygiene ticket; the same sink behind an authenticated endpoint that processes user uploads is a critical. The code review's credibility rests on that distinction, and clients trust a report more, not less, when it says what could not be confirmed.

## What the classes leave observable

| Finding class | Runtime artifact | Detection anchor | Noise |
|---|---|---|---|
| BinaryFormatter / TypeNameHandling sink hit | serialization exceptions on crafted payloads | app exception logs on deserializer paths | medium |
| Forged ViewState | __VIEWSTATE posts failing MAC or carrying odd structure | ASP.NET event 131/130-class validation failures, WAF on __VIEWSTATE | low |
| machineKey reuse | identical ViewState accepted across apps | config-drift scan of web.config files | near zero |
| ORDER BY injection | 500s and latency deltas on sort parameters | error-rate by parameter, SQL audit records | medium |
| Weak token generation | low-entropy reset tokens accepted twice | token-space anomaly on reset endpoints | low |

For Framework hosts specifically, the event log entries that matter are the ASP.NET state-validation failures (`Event Code: 4005`-class request-validation events and Viewstate MAC verification failures in the Application log) -- they are the closest thing .NET gives you to a forged-state tripwire, and almost nobody ships them to a SIEM.

Why do I read web.config before any C#? Because of an engagement where the code review of a large Framework application found nothing exploitable in a week of reading -- genuinely disciplined code. The breakthrough was a build script that copied one machineKey into every environment's web.config, including a staging environment whose source I could read through an unrelated disclosure finding. Staging's key was production's key; ViewState forgery against production followed, and the clean codebase was compromised by a line of XML nobody considered code. In .NET the trust roots are configuration, and configuration is reviewed by no one.

The claim I will put my name to: in .NET the review is archaeology plus configuration -- find the oldest utility everyone depends on and read every key in web.config, because the code was patched and the trust roots were not.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
