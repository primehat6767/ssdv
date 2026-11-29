#Requires -Version 5.1
<#
Private channel: server and client in one script.
#>
param(
    [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Mode,
    [string]$HostName       = '127.0.0.1',
    [int]$Port              = 5555,
    [string]$Bind           = '0.0.0.0',
    [string]$Fingerprint,
    [string]$Name           = $env:USERNAME,
    [int]$SessionMinutes    = 10
)

$ErrorActionPreference = 'Stop'
$utf8        = [Text.UTF8Encoding]::new($false)
$MaxImageMB  = 10
$ImageExts   = @('.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp')
$InboxDir    = Join-Path $env:TEMP 'PrivateChat'

function Get-Fingerprint([byte[]]$Raw) {
    $sha = [Security.Cryptography.SHA256]::Create()
    ([BitConverter]::ToString($sha.ComputeHash($Raw)) -replace '-', '').ToLower()
}

function Get-ServerCert {
    $cert = Get-ChildItem Cert:\CurrentUser\My |
            Where-Object { $_.Subject -eq 'CN=PrivateChat' } | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -Subject 'CN=PrivateChat' `
                -CertStoreLocation Cert:\CurrentUser\My `
                -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddYears(5)
    }
    $cert
}

function Set-Theme {
    try {
        [Console]::BackgroundColor = 'Black'
        [Console]::ForegroundColor = 'Gray'
        Clear-Host
    } catch {}
}

function Show-Header {
    param([string]$Role, [string[]]$Info)
    Set-Theme
    $Host.UI.RawUI.WindowTitle = "Private Channel - $Role"
    Write-Host ''
    Write-Host "Private Channel ($Role)" -ForegroundColor White
    Write-Host "Identity:   $Name"
    foreach ($line in $Info) { Write-Host $line }
    Write-Host 'Encryption: TLS 1.2 (self-signed)'
    Write-Host "Session:    $SessionMinutes minute limit"
    Write-Host ''
}

function Send-Image {
    param($Writer, [string]$Path)
    $Path = $Path.Trim('"', ' ')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }

    $item = Get-Item -LiteralPath $Path
    if ($ImageExts -notcontains $item.Extension.ToLower()) {
        throw "Unsupported type. Allowed: $($ImageExts -join ', ')"
    }
    if ($item.Length -gt ($MaxImageMB * 1MB)) { throw "File exceeds $MaxImageMB MB." }

    $safeName = $item.Name -replace '[|\r\n]', '_'
    $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($item.FullName))
    $Writer.WriteLine("I:$safeName|$b64")
    return $item.Name
}

function Receive-Image {
    param([string]$Payload)
    $sep = $Payload.IndexOf('|')
    if ($sep -lt 1) { throw 'Malformed image payload.' }

    $name  = [IO.Path]::GetFileName($Payload.Substring(0, $sep))
    $bytes = [Convert]::FromBase64String($Payload.Substring($sep + 1))

    if (-not (Test-Path $InboxDir)) { New-Item -ItemType Directory -Path $InboxDir | Out-Null }
    $dest = Join-Path $InboxDir ("{0}_{1}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $name)
    [IO.File]::WriteAllBytes($dest, $bytes)
    [PSCustomObject]@{ Name = $name; Path = $dest; Size = $bytes.Length }
}

function Show-Header2 { }

function Start-Chat {
    param($Reader, $Writer, [string]$Me, [string]$Peer)

    $deadline = (Get-Date).AddMinutes($SessionMinutes)
    $state    = @{ Warned = $false; LastSecond = -1 }
    $buf      = [Text.StringBuilder]::new()

    $queue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({
        param($r, $q)
        try { while ($null -ne ($line = $r.ReadLine())) { $q.Enqueue($line) } } catch {}
        $q.Enqueue('__DISCONNECTED__')
    }).AddArgument($Reader).AddArgument($queue)
    [void]$ps.BeginInvoke()

    function Get-Remaining {
        $r = $deadline - (Get-Date)
        if ($r.TotalSeconds -lt 0) { [TimeSpan]::Zero } else { $r }
    }

    function Write-Log {
        param([string]$Text, [ConsoleColor]$Color = 'Gray')
        $w = [Math]::Max(1, [Console]::BufferWidth - 1)
        Write-Host ("`r" + (' ' * $w) + "`r") -NoNewline
        Write-Host $Text -ForegroundColor $Color
    }

    function Redraw-Prompt {
        $r     = Get-Remaining
        $w     = [Math]::Max(1, [Console]::BufferWidth - 1)
        $line  = "[{0:mm\:ss}] {1}> {2}" -f $r, $Me, $buf.ToString()
        if ($line.Length -gt $w) { $line = $line.Substring($line.Length - $w) }
        Write-Host -NoNewline ("`r" + $line.PadRight($w)) -ForegroundColor White
        $state.LastSecond = [int][math]::Ceiling($r.TotalSeconds)
    }

    Write-Log ("[{0}] Connected to {1}. Commands: /image <path>, /quit" -f (Get-Date -Format 'HH:mm'), $Peer) 'DarkGray'
    Redraw-Prompt

    try {
        while ($true) {
            if ((Get-Remaining).TotalSeconds -le 0) {
                Write-Log ("[{0}] Session time limit of {1} minutes reached." -f (Get-Date -Format 'HH:mm'), $SessionMinutes) 'DarkGray'
                return
            }

            if (-not $state.Warned -and (Get-Remaining).TotalSeconds -le 60) {
                $state.Warned = $true
                Write-Log '[Notice] One minute remaining.' 'Yellow'
                Redraw-Prompt
            }

            $msg = $null
            while ($queue.TryDequeue([ref]$msg)) {
                if ($msg -eq '__DISCONNECTED__') {
                    Write-Log ("[{0}] {1} disconnected." -f (Get-Date -Format 'HH:mm'), $Peer) 'DarkGray'
                    return
                }
                $time = Get-Date -Format 'HH:mm'
                if ($msg.StartsWith('T:')) {
                    Write-Log ("[{0}] {1}: {2}" -f $time, $Peer, $msg.Substring(2)) 'Cyan'
                }
                elseif ($msg.StartsWith('I:')) {
                    try {
                        $img = Receive-Image -Payload $msg.Substring(2)
                        Write-Log ("[{0}] {1} sent an image: {2} ({3} KB)" -f $time, $Peer, $img.Name, [math]::Round($img.Size / 1KB)) 'Cyan'
                        Write-Log ("           saved to: {0}" -f $img.Path) 'DarkGray'
                    } catch {
                        Write-Log ("[Error] Could not receive image: {0}" -f $_.Exception.Message) 'Red'
                    }
                }
                Redraw-Prompt
            }

            $second = [int][math]::Ceiling((Get-Remaining).TotalSeconds)
            if ($second -ne $state.LastSecond) { Redraw-Prompt }

            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 40; continue }

            $key = [Console]::ReadKey($true)
            if ($key.Key -eq [ConsoleKey]::Enter) {
                $text = $buf.ToString().Trim()
                [void]$buf.Clear()
                $time = Get-Date -Format 'HH:mm'

                if ($text -eq '/quit') {
                    Write-Log '[Session closed.]' 'DarkGray'
                    return
                }
                elseif ($text -match '^/image\s+(.+)$') {
                    try {
                        $fname = Send-Image -Writer $Writer -Path $Matches[1]
                        Write-Log ("[{0}] {1}: sent image {2}" -f $time, $Me, $fname) 'White'
                    } catch {
                        Write-Log ("[Error] {0}" -f $_.Exception.Message) 'Red'
                    }
                }
                elseif ($text) {
                    $Writer.WriteLine("T:$text")
                    Write-Log ("[{0}] {1}: {2}" -f $time, $Me, $text) 'White'
                }
                Redraw-Prompt
            }
            elseif ($key.Key -eq [ConsoleKey]::Backspace) {
                if ($buf.Length -gt 0) {
                    $buf.Length = $buf.Length - 1
                    Redraw-Prompt
                }
            }
            elseif ($key.KeyChar -ne [char]0 -and -not [char]::IsControl($key.KeyChar)) {
                [void]$buf.Append($key.KeyChar)
                Redraw-Prompt
            }
        }
    }
    catch {
        Write-Log ("[Error] Connection lost: {0}" -f $_.Exception.Message) 'Red'
    }
    finally {
        $ps.Stop(); $rs.Close()
    }
}

function Invoke-Server {
    $cert = Get-ServerCert
    $fp   = Get-Fingerprint $cert.RawData

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($Bind), $Port)
    $listener.Start()
    Show-Header -Role 'Server' -Info @("Port:       $Port", "Fingerprint: $fp")
    Write-Host 'Waiting for a client...'

    $tcp = $listener.AcceptTcpClient()
    $listener.Stop()

    $ssl = [Net.Security.SslStream]::new($tcp.GetStream(), $false)
    try {
        $ssl.AuthenticateAsServer($cert, $false, [Security.Authentication.SslProtocols]::Tls12, $false)
        $reader = [IO.StreamReader]::new($ssl, $utf8)
        $writer = [IO.StreamWriter]::new($ssl, $utf8)
        $writer.AutoFlush = $true

        $writer.WriteLine($Name)
        $peer = $reader.ReadLine()
        Start-Chat -Reader $reader -Writer $writer -Me $Name -Peer $peer
    }
    finally { $ssl.Dispose(); $tcp.Dispose() }
}

function Invoke-Client {
    if (-not $Fingerprint) { throw 'A -Fingerprint from the server is required.' }
    $expected = $Fingerprint.ToLower() -replace '[^0-9a-f]', ''

    Show-Header -Role 'Client' -Info @("Target:     ${HostName}:$Port", 'Verification: server fingerprint')

    $tcp = [Net.Sockets.TcpClient]::new()
    $tcp.Connect($HostName, $Port)

    $validate = [Net.Security.RemoteCertificateValidationCallback]{
        param($sender, $cert, $chain, $errors)
        (Get-Fingerprint $cert.GetRawCertData()) -eq $expected
    }

    $ssl = [Net.Security.SslStream]::new($tcp.GetStream(), $false, $validate)
    try {
        $ssl.AuthenticateAsClient('PrivateChat')
        $reader = [IO.StreamReader]::new($ssl, $utf8)
        $writer = [IO.StreamWriter]::new($ssl, $utf8)
        $writer.AutoFlush = $true

        $peer = $reader.ReadLine()
        $writer.WriteLine($Name)
        Start-Chat -Reader $reader -Writer $writer -Me $Name -Peer $peer
    }
    finally { $ssl.Dispose(); $tcp.Dispose() }
}

switch ($Mode) {
    'Server' { Invoke-Server }
    'Client' { Invoke-Client }
}
