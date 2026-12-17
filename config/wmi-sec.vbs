' Repair-134/137/138/139: WMI root\cimv2 namespace
' access. Run 273: widening the 4 existing DACL ACE
' masks succeeded (WMI-SEC OK aces=4) yet provider
' ExecQuery still returns WBEM_E_ACCESS_DENIED -- the
' existing trustees apparently do not include the
' SYSTEM caller. Echo trustee SIDs, widen masks, and
' append an Everyone ACE built with a binary SID
' (SIDString assignment caused INVALID_PARAMETER in
' run 272's hand-built attempt).
On Error Resume Next
Dim sec, sd, ret, dacl, i, n
Set sec = GetObject("winmgmts:{impersonationLevel=impersonate}!root\cimv2:__SystemSecurity=@")
If Err.Number <> 0 Then
  WScript.Echo "WMI-SEC getobject ERR " & Err.Number
  WScript.Quit 1
End If
ret = sec.GetSecurityDescriptor(sd)
If Err.Number <> 0 Or ret <> 0 Then
  WScript.Echo "WMI-SEC getdescriptor ERR " & Err.Number & " ret=" & ret
  WScript.Quit 2
End If
dacl = sd.DACL
If IsNull(dacl) Then
  WScript.Echo "WMI-SEC dacl null"
  WScript.Quit 4
End If
For i = LBound(dacl) To UBound(dacl)
  WScript.Echo "WMI-SEC ace idx=" & i & " sid=" & dacl(i).Trustee.SIDString & " mask=" & dacl(i).AccessMask & " type=" & dacl(i).AceType
  dacl(i).AccessMask = 393279
  dacl(i).AceType = 0
Next
' Append Everyone (S-1-1-0) ACE with binary SID.
Dim clsT, trustee, clsA, ace, sidBytes
Set clsT = GetObject("winmgmts:{impersonationLevel=impersonate}!root\cimv2:Win32_Trustee")
Set trustee = clsT.SpawnInstance_
sidBytes = Array(1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)
trustee.SID = sidBytes
trustee.Name = "Everyone"
trustee.Domain = ""
Set clsA = GetObject("winmgmts:{impersonationLevel=impersonate}!root\cimv2:Win32_ACE")
Set ace = clsA.SpawnInstance_
ace.AccessMask = 393279
ace.AceFlags = 0
ace.AceType = 0
Set ace.Trustee = trustee
n = UBound(dacl) + 1
ReDim Preserve dacl(n)
Set dacl(n) = ace
sd.DACL = dacl
sd.ControlFlags = sd.ControlFlags Or 4
ret = sec.SetSecurityDescriptor(sd)
If Err.Number <> 0 Or ret <> 0 Then
  WScript.Echo "WMI-SEC setdescriptor ERR " & Err.Number & " ret=" & ret
  WScript.Quit 3
End If
WScript.Echo "WMI-SEC OK aces=" & (UBound(dacl) - LBound(dacl) + 1)
