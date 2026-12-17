' Repair-134/137/138: widen WMI root\cimv2 namespace
' access. Run 268/271/272: provider-backed WMI classes
' return WBEM_E_ACCESS_DENIED (0x80041003) while
' GetObject and intrinsic __Namespace enumeration
' succeed; the minimal PE repository namespace SD
' grants read only, and SPP HWID generation rides the
' provider query path. Run 272: SetSecurityDescriptor
' rejected hand-built ACEs (WBEM_E_INVALID_PARAMETER
' 0x80041008). Widen the existing DACL ACE masks in
' place instead -- trustees stay valid by construction.
On Error Resume Next
Dim sec, sd, ret, dacl, i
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
  dacl(i).AccessMask = 393279
  dacl(i).AceType = 0
Next
sd.DACL = dacl
sd.ControlFlags = sd.ControlFlags Or 4
ret = sec.SetSecurityDescriptor(sd)
If Err.Number <> 0 Or ret <> 0 Then
  WScript.Echo "WMI-SEC setdescriptor ERR " & Err.Number & " ret=" & ret
  WScript.Quit 3
End If
WScript.Echo "WMI-SEC OK aces=" & (UBound(dacl) - LBound(dacl) + 1)
