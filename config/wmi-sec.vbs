' Repair-134: grant WMI root\cimv2 namespace access.
' Run 268: provider-backed WMI classes return
' WBEM_E_ACCESS_DENIED (0x80041003) while intrinsic
' __Namespace enumeration succeeds -- the minimal PE
' repository namespace security descriptor denies the
' provider query path SPP HWID generation rides on.
' Set a DACL granting SYSTEM, Administrators and
' Everyone full WBEM rights on root\cimv2.
On Error Resume Next
Dim sec, sd, dacl, ace, trustee
Set sec = GetObject("winmgmts:{impersonationLevel=impersonate}!root\cimv2:__SystemSecurity=@")
If Err.Number <> 0 Then
  WScript.Echo "WMI-SEC getobject ERR " & Err.Number
  WScript.Quit 1
End If
Dim ret
ret = sec.GetSecurityDescriptor(sd)
If Err.Number <> 0 Or ret <> 0 Then
  WScript.Echo "WMI-SEC getdescriptor ERR " & Err.Number & " ret=" & ret
  WScript.Quit 2
End If
Set dacl = CreateObject("WbemScripting.SWbemObject")
' Build three ACEs: SYSTEM (S-1-5-18), Administrators
' (S-1-5-32-544), Everyone (S-1-1-0); full WBEM rights.
Dim sids, i
sids = Array("S-1-5-18", "S-1-5-32-544", "S-1-1-0")
Dim aces()
ReDim aces(2)
For i = 0 To 2
  Set trustee = CreateObject("WbemScripting.SWbemObject")
  ' Win32_Trustee via SpawnInstance on the class
  Dim cls
  Set cls = GetObject("winmgmts:{impersonationLevel=impersonate}!root\cimv2:Win32_Trustee")
  Set trustee = cls.SpawnInstance_
  trustee.SIDString = sids(i)
  Dim aceCls
  Set aceCls = GetObject("winmgmts:{impersonationLevel=impersonate}!root\cimv2:Win32_ACE")
  Set ace = aceCls.SpawnInstance_
  ace.AccessMask = 131071
  ace.AceFlags = 0
  ace.AceType = 0
  Set ace.Trustee = trustee
  Set aces(i) = ace
Next
sd.DACL = aces
sd.ControlFlags = 4
ret = sec.SetSecurityDescriptor(sd)
If Err.Number <> 0 Or ret <> 0 Then
  WScript.Echo "WMI-SEC setdescriptor ERR " & Err.Number & " ret=" & ret
  WScript.Quit 3
End If
WScript.Echo "WMI-SEC OK"
