#Requires -Version 5.1
<#
Private channel: server and client in one script.
#>
param(
    [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Mode,
    [string]$HostName       = '127.0.0.1',
    [int]$Port              = 5555,
    [string]$Fingerprint,
    [string]$Name           = $env:USERNAME,
    [int]$SessionMinutes    = 10
)

$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false)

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
    Write-Host "Encryption: TLS 1.2 (self-signed)"
    Write-Host "Session:    $SessionMinutes minute limit"
    Write-Host ''
}

function Start-Chat {
    param($Reader, $Writer, [string]$Me, [string]$Peer)

    $deadline  = (Get-Date).AddMinutes($SessionMinutes)
    $warned    = $false
    $lastShown = -1
    $buf       = [Text.StringBuilder]::new()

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
    function Clear-Line {
        Write-Host ("`r" + (' ' * ([Console]::BufferWidth - 1)) + "`r") -NoNewline
    }
    function Write-Log {
        param([string]$Text, [ConsoleColor]$Color = 'Gray')
        Clear-Line
        Write-Host $Text -ForegroundColor $Color
    }
    function Redraw-Prompt {
        Clear-Line
        $r = Get-Remaining
        $script:lastShown = [int][math]::Ceiling($r.TotalSeconds)
        Write-Host -NoNewline ("[{0:mm\:ss}] {1}> " -f $r, $Me) -ForegroundColor White
        Write-Host -NoNewline $buf.ToString()
    }

    Write-Log ("[{0}] Connected to {1}. Type /quit to exit." -f (Get-Date -Format 'HH:mm'), $Peer) 'DarkGray'
    Redraw-Prompt

    try {
        while ($true) {
            if ((Get-Remaining).TotalSeconds -le 0) {
                Write-Log ("[{0}] Session time limit of {1} minutes reached." -f (Get-Date -Format 'HH:mm'), $SessionMinutes) 'DarkGray'
                return
            }

            if (-not $warned -and (Get-Remaining).TotalSeconds -le 60) {
                $warned = $true
                Write-Log '[Notice] One minute remaining.' 'Yellow'
                Redraw-Prompt
            }

            $msg = $null
            while ($queue.TryDequeue([ref]$msg)) {
                if ($msg -eq '__DISCONNECTED__') {
                    Write-Log ("[{0}] {1} disconnected." -f (Get-Date -Format 'HH:mm'), $Peer) 'DarkGray'
                    return
                }
                Write-Log ("[{0}] {1}: {2}" -f (Get-Date -Format 'HH:mm'), $Peer, $msg) 'Cyan'
                Redraw-Prompt
            }

            $shown = [int][math]::Ceiling((Get-Remaining).TotalSeconds)
            if ($shown -ne $lastShown) { Redraw-Prompt }

            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 40; continue }

            $key = [Console]::ReadKey($true)
            if ($key.Key -eq [ConsoleKey]::Enter) {
                $text = $buf.ToString().Trim()
                [void]$buf.Clear()
                if ($text -eq '/quit') {
                    Write-Log '[Session closed.]' 'DarkGray'
                    return
                }
                if ($text) {
                    $Writer.WriteLine($text)
                    Write-Log ("[{0}] {1}: {2}" -f (Get-Date -Format 'HH:mm'), $Me, $text) 'White'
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

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $Port)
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
