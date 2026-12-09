# nemesiis_poc
Working PoC for the NemesIIS chain (CVE-2026-142748) against a lab IIS server.

Tested on ASP.NET 4.0.30319 (4.8.9316.0) on Windows Server 2025.

Ngl this was slopped with Deepseek V4.1 1017. im crine.

## Lab environment

| Item | Value |
|---|---|
| OS | Windows Server 2025, build 10.0.26100.32230 |
| Web server | Microsoft IIS 10.0 |
| .NET Framework | 4.8.09032; ASP.NET 4.0.30319 (4.8.9316.0) |
| Site | Default Web Site, `C:\inetpub\wwwroot`, DefaultAppPool |
| App pool identity | `IIS APPPOOL\DefaultAppPool` (ApplicationPoolIdentity, 64-bit) |
| Compilation target | no `targetFramework` configured → legacy path handling is on |
| ASP.NET cache | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files` |

The WinSxS DCS-compressed page used for the final gadget on this host is:

```
C:\Windows\WinSxS\amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d\default.aspx
```

It starts with the DCS signature `44 43 53 01` (`DCS\x01`) and contains no
`<%@ Page Language=... %>` declaration, so ASP.NET compiles it as VB.NET and
emits the binary as literal HTML.

## References

- Searchlight Cyber, "NemesIIS: Pre-Authentication Remote Code Execution in
  Microsoft IIS and ASP.NET Framework" (CVE-2026-142748):
  <https://www.slcyber.io/research/nemesiis-writeup>
- Soroush Dalili, cookieless DuoDrop / CVE-2023-36899 background:
  <https://soroush.me/blog/cookieless-duodrop-iis-auth-bypass-app-pool-privesc-in-asp-net-framework-cve-2023-36899>
- PT Swarm, source code disclosure in ASP.NET apps:
  <https://ptswarm.com/blog/source-code-disclosure-in-asp-net-apps/>

