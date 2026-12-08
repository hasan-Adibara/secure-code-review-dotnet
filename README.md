# Secure Code Review: .NET

.NET review patterns across ASP.NET Core and ASP.NET Framework, covering the deserialization and crypto failures that dominate real findings plus the EF Core, ViewState and machineKey issues that still pay out years after the guidance was written. The .NET estates I assess tend to run critical business logic, so the stakes on this review are usually higher than the codebase's visibility suggests.

## Deserialization: the

standing critical class `BinaryFormatter` is the headline and it is still alive in long-lived internal tools: it deserializes to arbitrary object graphs, and gadget chains in commonly loaded assemblies make it RCE. Check also `NetDataContractSerializer`, `ObjectStateFormatter`, and
- the one that surfaces in API code - Json.NET with `TypeNameHandling` set to `All` or `Auto`, which embeds type names in payloads and hands the deserializer an injection point. My first grep pass is `BinaryFormatter`, `TypeNameHandling`, `NetDataContractSerializer`, and `ObjectStateFormatter`; any hit goes into the dynamic verification queue immediately. The failure pattern is consistency: these calls live in utilities written before the guidance, which half the application now depends on, which is why removal is a project and not a patch.

##

ASP.NET Framework specifics: ViewState and machineKey For Framework applications, ViewState configuration decides a whole finding class. ViewState with MAC validation disabled is wrappable; ViewState signed but not encrypted leaks structure; and a custom `machineKey` in web.config - especially one copied from a tutorial, or worse, shared across applications - means an attacker who learns it forges ViewState at will. I read every web.config for `machineKey`, `enableViewStateMac`, `viewStateEncryptionMode`, and `requestValidationMode`. Request validation bypass patterns and the parser quirks between IIS routing and ASP.NET round out the Framework-specific surface; a path that normalizes differently at the two layers is an auth bypass waiting for the right route.

## Injection and file handling

String-built SQL persists in

ADO.NET code paths: `CommandType.Text` with concatenation, dynamic ORDER BY construction, and stored procedure calls that assemble SQL inside. EF Core is safer but not safe: `FromSqlRaw` and `ExecuteSqlRaw` with interpolated values, and any LINQ expression built dynamically from strings. Path handling has its own .NET trap: `Path.Combine(base, userInput)` returns the user input verbatim when it is rooted, which turns an innocent-looking combine into a traversal. Upload handling follows the same review shape as any stack, with the addition that IIS extension mapping and classic `ashx`/`asmx` handlers change what "executable" means on a given box.

## Crypto, Blazor and API surface

`Random` for security values instead of `RandomNumberGenerator`, hardcoded keys in appsettings and web.config, and MD5 or SHA1 anywhere authentication-adjacent are standing checks. For Blazor and modern APIs: review rendering of untrusted HTML, anti-forgery coverage on state- changing endpoints, and CORS policies that reflect origins. Verify each finding dynamically where scope allows - a machineKey finding in particular deserves a controlled proof, because its impact is routinely underestimated until demonstrated.

## WCF and legacy service surface

Estates that have been .NET since the 2000s almost always carry WCF or ASMX endpoints that nobody has reviewed since the original delivery. Check for services exposed with basicHttpBinding (no transport security by default), metadata exchange enabled publicly (service contract enumeration), and custom authentication implemented in the service layer rather than the binding. These endpoints are frequently absent from the API inventory the client gives you, which makes discovering them a finding in itself. A quick pass over the serviceModel sections in web.config tells you in minutes whether that conversation is worth scheduling.

Scope and authorization. Review requires authorized repository and configuration access; dynamic proofs run only in in-scope environments. Deserialization and machineKey findings can yield full server compromise, so evidence is captured carefully and no payloads are left behind.