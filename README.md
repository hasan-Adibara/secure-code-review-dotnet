# Secure code review: .NET -- find the oldest utility, read every trust root

Fourteen web.config files. One machineKey, identical in all of them. That single line of XML did more damage than every code-level weakness the application had produced in its lifetime, and none of the fourteen had been reviewed by anyone as a secret. .NET estates run the payroll systems, the internal ERP tools, and the customer-facing portals that nobody is allowed to rewrite, and that mix decides where the review effort belongs. The headline classes -- BinaryFormatter deserialization and ViewState/machineKey abuse -- are old, loud in the guidance, and still alive in production, which tells you something important: in .NET, the age of the pattern correlates with reachability, because old utilities accrete dependencies until half the application routes through them. My review of a .NET codebase is therefore a hunt for the oldest utility class and a map of who calls it.

The mental model I review .NET with is the trust radius: every serializer, key, and parser in the codebase has a radius -- the set of inputs it will convert into live objects -- and .NET's danger is that a few legacy primitives have unbounded radii. BinaryFormatter trusts anything you hand it. A machineKey trusts anything signed with it, wherever it was reused. TypeNameHandling trusts type names arriving over the wire. Modern .NET shrank the radii of the new APIs, but the old ones are still loaded, still referenced by shared utilities, and still reachable -- so the review is a radius audit: enumerate the unbounded-radius primitives, then measure how far the call graph carries them. Distance from a request to an unbounded radius is the entire severity question.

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

## The operator's decision path

Fork one: review the C# or the configs first. The tempting option is the code, because code review is the job title. Wrong turn for .NET specifically -- the config layer holds the trust roots, and trust roots decide whether code-level findings are exploitable at all (a machineKey turns a modest ViewState finding into RCE; `enableViewStateMac` flips whole classes on and off). A week of C# reading with unread configs is a review of the wrong layer. Configs first, then code, is the order the estate's actual risk lives in.

Fork two, on a BinaryFormatter hit: trace statically or verify dynamically first. The tempting option is the full static trace to a request source, because a clean trace makes an airtight report. Wrong economics -- gadget-chain deserialization is expensive to trace through shared utilities and cheap to probe: one crafted payload with a canary type name to the suspected endpoint, and a serialization exception in the logs confirms the sink is live in seconds. Probe first to confirm reachability, then trace to document the path. The exception log is the trace's receipt.

Fork three, on machineKey reuse across applications: report per-app or report the pattern. The tempting option is fourteen findings, one per web.config, because the scanner produces them that way. Wrong turn -- fourteen line items get batched into a ticket and the *pattern* (build script copying one key) survives. The right report is one finding about the mechanism that copies the key, with the fourteen as evidence, because the fix is in the build script, and no per-app rotation survives the next build.

## The arithmetic of keys and token spaces

The numbers behind the trust-radius claims are worth computing once. ViewState validation keys are commonly 64 hex characters -- 256 bits of entropy when properly generated, which is why forging ViewState requires *learning* the key, never guessing it: 2^256 at any realistic rate is heat death territory. The failure is therefore always key discovery (staging source disclosure, tutorial keys, config leaks), never brute force -- a tutorial machineKey has, by definition, entropy the attacker already possesses. Token generation is the opposite failure: `System.Random` seeded from the environment produces sequences from a search space of at most 2^48 states (the algorithm's internal state), and at 10 million guesses per second that is 2^48 / 10^7 seconds -- about nine months against a single sequence, but reset tokens validated with rate limits off and predictable seeds collapse far further; the practical attack uses the *observed* token to infer the seed, which takes seconds offline once you have one sample. `Guid.NewGuid()` is 122 random bits and fine; `new Random().Next()` for a PIN is 31 bits at best and worse when the seed is time-derived, where the search space is the seconds since boot. These distinctions decide severity, and they take one line of arithmetic each -- which is why the crypto pass is cheap and its absence is expensive.

## EF Core and the ORM's quiet gaps

Entity Framework parameterizes by default, and that default is why the surviving injection findings are so concentrated. `FromSqlRaw` and `FromSqlInterpolated` with concatenated input, `SqlQuery` on older stacks, dynamic LINQ libraries parsing strings into expression trees, and the classic ORDER BY gap -- sort columns and directions cannot be parameterized and get string-built everywhere -- are the real pass list. I also check `ExecuteSqlRaw` for string interpolation and look at what the codebase does with stored procedures that internally concatenate. What happened here is that the ORM moved the injection surface rather than closing it: the vulnerable lines now look safe, they pass a grep for "query + concatenate", and they survive every checklist-based review. What still catches them is data-flow reading: where does request input become a sort parameter, a filter string, a column name. I have pulled ORDER BY injection out of applications whose scanner reports showed zero SQL findings, because the scanner tests for string-concatenation patterns the ORM already refactored away.

## Crypto misuse: the defaults are rarely the problem, the shortcuts are

.NET makes the modern crypto APIs easy to use correctly and the review therefore focuses on the shortcuts around them. `MD5` and `SHA1` for anything authentication-adjacent, `System.Random` where `RandomNumberGenerator` belongs (tokens, reset codes, OTPs are the usual victims), static IVs or ECB mode chosen "for testability", and keys committed to source or config -- `appsettings.json` is where I look first, along with connection strings that carry integrated-security assumptions that break in deployment. Password handling has its own fingerprints: fast hashes where PBKDF2/Argon2 belongs, and salt stored as a constant. The subtle class is ciphertext-oracle structure: error messages that distinguish padding failure from decryption success (the padding-exception path) turn into decryptors over time. Crypto findings rarely break on day one -- they break when an adjacent primitive (a verbose error, a leaked key, a brute-forceable token space) gives the attacker a lever. Reviewing crypto in isolation misses this; I review it as part of the system's failure modes. The practical checklist is short: enumerate every token the system generates, ask what entropy backs it, and then ask what the adjacent error messages reveal about it.

## Parser differentials and the verification habit

Framework-era routing still carries parser differentials: the path IIS normalizes is not always the path ASP.NET sees, request-validation bypasses via encoding and content-type tricks persist, and a route that normalizes differently in the two layers is an auth bypass waiting for a boundary condition. My closing discipline is dynamic verification: every static finding gets proved against a running instance or explicitly downgraded to a weakness observation with the gap stated. A deserialization sink with no reachable source is a hygiene ticket; the same sink behind an authenticated endpoint that processes user uploads is a critical. The code review's credibility rests on that distinction, and clients trust a report more, not less, when it says what could not be confirmed.

## What the exploitation costs in noise

Cost accounting for .NET-specific exploitation is unusually favorable to the tester, which is worth knowing before you spend it. A forged-ViewState proof is one POST carrying a crafted `__VIEWSTATE` -- quiet at the network level, but the failed MAC validation (if the key is wrong) or the successful forgery (if right) lands in the Application event log as state-validation failures, so on a monitored Framework host the forgery itself is the detection. BinaryFormatter probing is louder than it looks: crafted payloads throw serialization exceptions that stack-trace the sink, and exception-log noise from a pentest IP is a pattern a decent App Insights setup notices. The quietest proof in the .NET kit is the config finding itself -- machineKey reuse needs no request at all, only the config evidence, which is why I lead with it whenever it exists. The loudest step in the whole class: demonstrating deserialization RCE, which combines an oversized distinctive payload with server-side code execution. One demonstration, one canary output, revert -- the gadget-chain proof does not need repetition to stand in a report.

## Failure modes of the review

The review fails in ways the framework itself enables. The false deserialization: a `TypeNameHandling.Auto` hit that is actually safe because the payload source is a trusted internal service with no request path -- wrong recovery: report the sink; right recovery: trace the *serialization* side too, because the injection point is wherever attacker data first enters the object graph, which may be a different endpoint than the sink. The ViewState that looks forgeable but is not: MAC enforcement inherited from machine.config even when web.config is silent -- the tell is a forgery attempt failing with MAC validation errors despite no explicit enableViewSta... setting; the recovery is reading the effective configuration (IIS manager or `aspnet_regiis -px` on the host), not the file alone. The token that looks weak but is strong: `Guid.NewGuid()` mistaken for `Random`-based, or entropy questions answered by reading the wrong constructor. And the quietest failure: reviewing the web project while the dangerous code lives in a referenced internal NuGet package built from another repo in the org -- the tell is a sink hit whose definition is not in the solution; the recovery is following the reference to the package source, because in .NET estates the oldest utility is often a package, and the package's repo is where the radius question actually gets answered.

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

## The dialectic: the strongest defense is removing the legacy primitives outright -- and the estate's own dependency graph protects them

BinaryFormatter, ViewState serialization, legacy remoting -- the classes that produce the worst findings in this file are all removable, and they survive because something depends on them: a vendor module that requires machineKey serialization, an internal library that calls the old formatter, a load-balancing scheme built on ViewState. Removing the primitive means confronting the dependency graph, and the graph is political as much as technical -- the vendor will not migrate, the owning team disbanded, the feature "will be rewritten next quarter" for the fourth time. The attacker reads this terrain better than the defenders do: they fingerprint the .NET version and the presence of legacy endpoints, and they assume the primitives are there because, in most large estates, they are. What would removal actually take? An inventory with call-path evidence (not just package references), a quarantine network path for anything that cannot be migrated, and a deadline mechanism -- the configs that would break are known, so the break is scheduled rather than discovered. The dialectic's hard question: is a hardened, monitored legacy primitive acceptable, or is it debt with interest? The answer this file lands on: acceptable only with an expiration date that someone other than the owning team enforces, because the owning team's expiration dates never arrive.

## End-to-end trace: one forged ViewState from key disclosure to code execution

Follow the attack and the defensive misses in parallel. (1) Disclosure -- the machineKey surfaces from a config file in a public repo, a backup archive, or a descriptive-path disclosure; one key, many applications, because farms share it. (2) Craft -- the attacker builds a ViewState payload carrying a gadget chain appropriate to the applications' assemblies, signed with the disclosed validation key; MAC generation is now theirs, so the signature layer vouches for them. (3) Submission -- the payload posts to any page that consumes ViewState without an explicit user key; the application deserializes during page load, before application-level authentication logic runs, which is why login pages are common victims. (4) Execution -- the gadget chain runs under the application pool identity; the process tree shows w3wp spawning an interpreter, which the detection artifact watches for. (6) Detection after the fact -- the w3wp child-process alert, if deployed, fires at step 4; without it, the compromise surfaces only when the post-exploitation traffic is noticed, days later. (7) The fix path -- rotate keys, enable the MAC toggle that was skipped for a load-balancer workaround, migrate the workaround, and shrink the key-sharing scope; each step is cheap individually and nobody schedules them until the trace above happens to them. The trace is seven steps and only two require the attacker to be skilled; the rest depend on configuration debt.

## Actor tiers on the same weakness

A commodity scanner tests for known ViewState-based CVEs with public tooling and fixed gadget lists; patching and the MAC toggle defeat them entirely. A skilled operator fingerprints the assemblies on the server (error pages leak versions and paths) and selects or compiles a chain for what is actually loaded; the custom chain defeats signature-based blocking but not the process-tree telemetry. A patient intrusion set does not attack ViewState at all until they are already inside the perimeter, at which point they read the machineKey from any farm member and treat the whole estate as one key away -- the tier lesson is that key scope, not key strength, is the state-tier's favorite property.

## Detection artifact: forged ViewState and suspicious w3wp child process

```text
# detection_rule: w3wp anomalous child process
# intent: catch deserialization code execution at the moment it happens
DATA:      EDR process events on IIS hosts
MATCH:     w3wp.exe spawning: cmd/powershell, msbuild, rundll32 with
           non-system DLL path, or any interpreter binary
ENRICH:    parent command line, module loads in preceding 5s, user context
ALERT-A:   w3wp -> powershell/cmd -> P1 (classic deserialization chain)
ALERT-B:   w3wp -> rundll32 with user-writable path -> P1
SUPPRESS:  documented CGI/fastcgi patterns; compiler tasks with CMDB owners
HUNT:      monthly review of all w3wp child events below alert threshold;
           recurring oddities become the next suppression or the next rule
```

The rule is deliberately primitive: gadget chains vary by estate, but the process tree of post-deserialization execution barely varies at all.

## What I would hunt next

Two threads. First: machineKey scope mapping as a repeatable audit -- one script that walks all configs, extracts keys, and reports the sharing graph would convert the blast-radius problem from folklore to data; the output is usually worse than anyone expects. Both are one-week projects that permanently improve the estate's self-knowledge.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
