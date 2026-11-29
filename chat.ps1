#Requires -Version 5.1
<#
Private channel (server & client dalam satu script).
#>
param(
    [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Mode,
    [string]$HostName    = '127.0.0.1',
    [int]$Port           = 5555,
    [string]$Fingerprint,
    [string]$Name        = $env:USERNAME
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

function Set-DarkTheme {
    try {
        [Console]::BackgroundColor = 'Black'
        [Console]::ForegroundColor = 'Green'
        Clear-Host
    } catch {}
}

function Show-Banner {
    param([string]$Role, [string[]]$Info)
    Set-DarkTheme
    $Host.UI.RawUI.WindowTitle = "PRIVATE CHANNEL :: $Role"
    Write-Host ''
    Write-Host '  ::::::::::::::::::::::::::::::::::::::::::::::::' -ForegroundColor DarkGreen
    Write-Host '        P R I V A T E   C H A N N E L' -ForegroundColor Green
    Write-Host '  ::::::::::::::::::::::::::::::::::::::::::::::::' -ForegroundColor DarkGreen
    Write-Host "  role     : $Role" -ForegroundColor DarkGreen
    Write-Host "  identity : $Name" -ForegroundColor DarkGreen
    foreach ($line in $Info) { Write-Host "  $line" -ForegroundColor DarkGreen }
    Write-Host '  enkripsi : TLS 1.2 (self-signed)' -ForegroundColor DarkGreen
    Write-Host '  ----------------------------------------------' -ForegroundColor DarkGreen
    Write-Host ''
}

function Start-Chat {
    param($Reader, $Writer, [string]$Me, [string]$Peer)

    $queue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({
        param($r, $q)
        try { while ($null -ne ($line = $r.ReadLine())) { $q.Enqueue($line) } } catch {}
        $q.Enqueue('__DISCONNECTED__')
    }).AddArgument($Reader).AddArgument($queue)
    [void]$ps.BeginInvoke()

    $buf = [Text.StringBuilder]::new()

    function Clear-Line {
        Write-Host ("`r" + (' ' * ([Console]::BufferWidth - 1)) + "`r") -NoNewline
    }
    function Redraw-Prompt {
        Clear-Line
        Write-Host -NoNewline ("[{0}] {1} > " -f (Get-Date -Format 'HH:mm'), $Me) -ForegroundColor Green
        Write-Host -NoNewline $buf.ToString() -ForegroundColor Green
    }

    Write-Host ("[{0}] --- tersambung dengan {1} ---" -f (Get-Date -Format 'HH:mm'), $Peer) -ForegroundColor DarkGray
    Write-Host "  ketik pesan lalu Enter   |   /quit untuk keluar" -ForegroundColor DarkGray
    Redraw-Prompt

    try {
        while ($true) {
            $msg = $null
            while ($queue.TryDequeue([ref]$msg)) {
                if ($msg -eq '__DISCONNECTED__') {
                    Clear-Line
                    Write-Host ("[{0}] --- {1} memutus koneksi ---" -f (Get-Date -Format 'HH:mm'), $Peer) -ForegroundColor DarkGray
                    return
                }
                Clear-Line
                Write-Host ("[{0}] {1} < {2}" -f (Get-Date -Format 'HH:mm'), $Peer, $msg) -ForegroundColor Red
                Redraw-Prompt
            }

            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 40; continue }

            $key = [Console]::ReadKey($true)
            if ($key.Key -eq [ConsoleKey]::Enter) {
                $text = $buf.ToString().Trim()
                [void]$buf.Clear()
                if ($text -eq '/quit') {
                    Write-Host ''
                    Write-Host '--- sesi ditutup ---' -ForegroundColor DarkGray
                    return
                }
                if ($text) {
                    $Writer.WriteLine($text)
                    Write-Host ''
                } else {
                    Clear-Line
                }
                Redraw-Prompt
                if (-not $text) { continue }
                Write-Host ''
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
        Write-Host ("`n[!] koneksi terputus: {0}" -f $_.Exception.Message) -ForegroundColor DarkRed
    }
}

function Invoke-Server {
    $cert = Get-ServerCert
    $fp   = Get-Fingerprint $cert.RawData

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $Port)
    $listener.Start()
    Show-Banner -Role 'SERVER' -Info @("port     : $Port", "fingerprint: $fp")
    Write-Host '  menunggu koneksi...' -ForegroundColor DarkGreen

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
    if (-not $Fingerprint) { throw 'Client wajib memakai -Fingerprint dari server.' }
    $expected = $Fingerprint.ToLower() -replace '[^0-9a-f]', ''

    Show-Banner -Role 'CLIENT' -Info @("target   : ${HostName}:$Port", 'verifikasi: fingerprint server')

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
