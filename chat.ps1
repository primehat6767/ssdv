#Requires -Version 5.1
<#
Chat privat CLI (server & client dalam satu script).
Server : .\chat.ps1 -Mode Server -Port 5555
Client : .\chat.ps1 -Mode Client -HostName 192.168.1.10 -Port 5555 -Fingerprint <sidik dari server>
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

function Start-Chat {
    param($Reader, $Writer, [string]$Me, [string]$Peer)

    # Thread latar belakang membaca pesan masuk ke antrean
    $queue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({
        param($r, $q)
        try { while ($null -ne ($line = $r.ReadLine())) { $q.Enqueue($line) } } catch {}
        $q.Enqueue('__DISCONNECTED__')
    }).AddArgument($Reader).AddArgument($queue)
    [void]$ps.BeginInvoke()

    $prompt = "$Me> "
    $buf = [Text.StringBuilder]::new()
    Write-Host "Terhubung dengan $Peer. Ketik pesan lalu Enter. /quit untuk keluar." -ForegroundColor Green
    Write-Host -NoNewline $prompt

    try {
        while ($true) {
            # Tampilkan pesan masuk tanpa merusak baris yang sedang diketik
            $msg = $null
            while ($queue.TryDequeue([ref]$msg)) {
                if ($msg -eq '__DISCONNECTED__') {
                    Write-Host "`n[$Peer terputus]" -ForegroundColor Yellow
                    return
                }
                Write-Host ("`r" + (' ' * ([Console]::BufferWidth - 1)) + "`r") -NoNewline
                Write-Host "$Peer> $msg" -ForegroundColor Cyan
                Write-Host -NoNewline "$prompt$($buf.ToString())"
            }

            if (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 40; continue }

            $key = [Console]::ReadKey($true)
            if ($key.Key -eq [ConsoleKey]::Enter) {
                $text = $buf.ToString().Trim()
                [void]$buf.Clear()
                Write-Host ''
                if ($text -eq '/quit') { return }
                if ($text) { $Writer.WriteLine($text) }
                Write-Host -NoNewline $prompt
            }
            elseif ($key.Key -eq [ConsoleKey]::Backspace) {
                if ($buf.Length -gt 0) {
                    $buf.Length = $buf.Length - 1
                    Write-Host -NoNewline "`b `b"
                }
            }
            elseif ($key.KeyChar -ne [char]0 -and -not [char]::IsControl($key.KeyChar)) {
                [void]$buf.Append($key.KeyChar)
                Write-Host -NoNewline $key.KeyChar
            }
        }
    }
    catch {
        Write-Host "`n[koneksi bermasalah: $($_.Exception.Message)]" -ForegroundColor Red
    }
}

function Invoke-Server {
    $cert = Get-ServerCert
    $fp   = Get-Fingerprint $cert.RawData

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $Port)
    $listener.Start()
    Write-Host "Server aktif di port $Port"
    Write-Host "Fingerprint (berikan ke client): $fp" -ForegroundColor Magenta
    Write-Host "Menunggu client..."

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

    $tcp = [Net.Sockets.TcpClient]::new()
    $tcp.Connect($HostName, $Port)

    # Hanya terima server yang sidik jarinya cocok (anti penyadapan / MITM)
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
