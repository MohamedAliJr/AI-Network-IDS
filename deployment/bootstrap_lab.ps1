#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $DebianRawImage,
    [Parameter(Mandatory)] [string] $JavaRuntimeBundle,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{0,24}$')] [string] $Name = 'IDS-LAB',
    [ValidateRange(1024, 65533)] [int] $FirstSshPort = 2324,
    [ValidateRange(1024, 65535)] [int] $DashboardPort = 8511,
    [switch] $SkipWindowsSetup
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = Split-Path $PSScriptRoot -Parent
$run = Join-Path $repo "data/bootstrap/$Name"
$debianImage = (Resolve-Path -LiteralPath $DebianRawImage).Path
$runtime = (Resolve-Path -LiteralPath $JavaRuntimeBundle).Path
$vbox = Join-Path $env:ProgramFiles 'Oracle/VirtualBox/VBoxManage.exe'
if (-not (Test-Path -LiteralPath $vbox -PathType Leaf)) {
    throw 'Install VirtualBox 7.2 for Windows first.'
}
$missingSsh = @('ssh.exe', 'scp.exe', 'ssh-keygen.exe') | Where-Object {
    -not (Get-Command $_ -CommandType Application -ErrorAction SilentlyContinue)
}
if ($missingSsh) {
    throw "Windows OpenSSH Client is missing: $($missingSsh -join ', '). Install OpenSSH Client in Windows Optional features, then reopen PowerShell."
}
if ($DashboardPort -in $FirstSshPort..($FirstSshPort+2)) { throw 'Dashboard and SSH ports must differ.' }
if (Test-Path -LiteralPath $run) { throw "Lab directory already exists: $run. Choose a fresh -Name." }
$manifest = Get-Content (Join-Path $PSScriptRoot 'java-runtime.json') -Raw | ConvertFrom-Json
if ((Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash -ne $manifest.bundle_sha256) {
    throw 'The Java archive checksum does not match the tested runtime manifest.'
}
function Invoke-LabNative {
    param([string]$Executable, [string[]]$Arguments)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE." }
}
function Write-LabSeedFile {
    param([string]$Path, [string]$Content)
    [IO.File]::WriteAllText($Path, $Content + "`n", [Text.UTF8Encoding]::new($false))
}
function New-LabSshKey {
    param([string]$Path)
    # Legacy native argument passing drops an empty string, so pass an explicit quoted argument.
    $emptyPassphrase = if ($PSVersionTable.PSVersion -lt [version]'7.3' -or $PSNativeCommandArgumentPassing -eq 'Legacy') { '""' } else { '' }
    Invoke-LabNative ssh-keygen.exe @('-q', '-t', 'ed25519', '-N', $emptyPassphrase, '-f', $Path)
}
function Invoke-LabVBox {
    Invoke-LabNative $vbox $args
}
function Confirm-FreePort {
    param([int]$Port)
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
    try { $listener.Start() } finally { $listener.Stop() }
}
function Get-AlpineClientImage {
    $file = 'alpine-3.24.4-x86_64-cloudinit-r0.qcow2'
    $checksum = 'deaf133ef03ea58fc38abcfe11ec8847d97a7e4b30b9ec5d9df62b945eead7a59638464bd4a421caca6498fe8e4ee5d0c8e21d828c34ec529aecc88ab6f01364'
    $assets = Join-Path $repo 'data/bootstrap-assets'
    $image = Join-Path $assets $file
    if (-not (Test-Path -LiteralPath $image -PathType Leaf)) {
        New-Item -ItemType Directory -Path $assets -Force | Out-Null
        $download = "$image.$([guid]::NewGuid()).part"
        try {
            Write-Host "Downloading Alpine Linux for the client VM"
            $url = "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud/$file"
            Invoke-LabNative curl.exe @('--fail', '--location', '--silent', '--show-error', '--output', $download, $url)
            if ((Get-FileHash -LiteralPath $download -Algorithm SHA512).Hash -ne $checksum) {
                throw 'The downloaded Alpine image failed its SHA-512 checksum check.'
            }
            Move-Item -LiteralPath $download -Destination $image
        } finally {
            if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download }
        }
    } elseif ((Get-FileHash -LiteralPath $image -Algorithm SHA512).Hash -ne $checksum) {
        throw "The cached Alpine image failed its SHA-512 checksum check. Remove $image and run the bootstrap again."
    }
    return $image
}
$roles = @('monitor', 'server', 'client')
$addresses = @{monitor='10.10.50.30'; server='10.10.50.20'; client='10.10.50.10'}
$vms = Invoke-LabVBox list vms
for ($i=0; $i -lt $roles.Count; $i++) {
    $vm = "$Name-$($roles[$i])"
    if ($vms -match ('^"' + [regex]::Escape($vm) + '" ')) { throw "VM already exists: $vm" }
    Confirm-FreePort ($FirstSshPort+$i)
}
Confirm-FreePort $DashboardPort

Push-Location $repo
$previousConfig = $env:IDS_CONFIG_PATH
try {
    $alpineImage = Get-AlpineClientImage
    if (-not $SkipWindowsSetup) { & (Join-Path $repo 'setup.ps1') }
    $python = Join-Path $repo '.venv/Scripts/python.exe'
    if (-not (Test-Path -LiteralPath $python)) { throw 'Run setup.ps1 or omit -SkipWindowsSetup.' }
    New-Item -ItemType Directory -Path $run | Out-Null
    $identity = Join-Path $run 'lab_key'
    New-LabSshKey $identity
    $publicKey = (Get-Content "$identity.pub" -Raw).Trim()
    $knownHosts = Join-Path $run 'known_hosts'
    $baseDisk = Join-Path $run 'debian-base.vdi'
    Invoke-LabVBox convertfromraw $debianImage $baseDisk --format VDI
    $ports = @{}
    for ($i=0; $i -lt $roles.Count; $i++) {
        $role = $roles[$i]
        $isClient = $role -eq 'client'
        $vm = "$Name-$role"
        $port = $FirstSshPort+$i
        $ports[$role] = $port
        $folder = Join-Path $run $role
        New-Item -ItemType Directory -Path $folder | Out-Null
        $hostKey = Join-Path $folder 'host_ed25519'
        New-LabSshKey $hostKey
        $hostPublic = (Get-Content "$hostKey.pub" -Raw).Trim()
        "[127.0.0.1]:$port $hostPublic" | Add-Content -LiteralPath $knownHosts -Encoding ascii
        $cloud = @{
            hostname=$vm.ToLowerInvariant()
            manage_etc_hosts=$true
            timezone='UTC'
            ssh_pwauth=$false
            disable_root=$true
            ssh_keys=@{ed25519_private=(Get-Content $hostKey -Raw); ed25519_public=$hostPublic}
            users=@(@{name='ids'; shell='/bin/bash'; lock_passwd=$true; sudo='ALL=(ALL) NOPASSWD:ALL'; ssh_authorized_keys=@($publicKey)})
        }
        $natInterface = 'enp0s3'
        $labInterface = 'enp0s8'
        if ($isClient) {
            $cloud.users[0].shell = '/bin/ash'
            $cloud.users[0].Remove('sudo')
            # Alpine sshd rejects locked shadow accounts even for public-key login.
            # This invalid hash permits key login without a usable password.
            $cloud.users[0].lock_passwd = $false
            $cloud.users[0].hashed_passwd = '$6$ids-disabled$invalid'
            $cloud.ssh = @{emit_keys_to_console=$false}
            $natInterface = 'eth0'
            $labInterface = 'eth1'
        }
        Write-LabSeedFile (Join-Path $folder 'user-data') ("#cloud-config`n" + ($cloud | ConvertTo-Json -Depth 12))
        $metadata = @{'instance-id'=[guid]::NewGuid().ToString(); 'local-hostname'=$vm.ToLowerInvariant()}
        Write-LabSeedFile (Join-Path $folder 'meta-data') ($metadata | ConvertTo-Json)
        $network = @{version=1; config=@(
            @{type='physical'; name=$natInterface; subnets=@(@{type='dhcp'})},
            @{type='physical'; name=$labInterface; subnets=@(@{type='static'; address=$addresses[$role]; netmask='255.255.255.0'})}
        )}
        Write-LabSeedFile (Join-Path $folder 'network-config') ($network | ConvertTo-Json -Depth 10)
        $viso = Join-Path $folder 'seed.viso'
        $grafts = foreach ($entry in @('user-data','meta-data','network-config')) {
            '"' + '/' + $entry + '=' + (Join-Path $folder $entry).Replace('\','/') + '"'
        }
        $seedOptions = @("--iprt-iso-maker-file-marker=$([guid]::NewGuid())", '--volume-id=cidata', '--rock-ridge', '--joliet', '--long-names')
        Write-LabSeedFile $viso (($seedOptions + $grafts) -join "`n")
        $disk = Join-Path $folder 'system.vdi'
        if ($isClient) {
            Invoke-LabVBox clonemedium disk $alpineImage $disk --format VDI
            $osType = 'Linux_64'
            $memory = 512
        } else {
            Invoke-LabVBox clonemedium disk $baseDisk $disk --format VDI
            Invoke-LabVBox modifymedium disk $disk --resize 10240
            $osType = 'Debian_64'
            $memory = 1024
        }
        Invoke-LabVBox createvm --name $vm --ostype $osType --basefolder (Join-Path $run 'vms') --register
        Invoke-LabVBox modifyvm $vm --memory $memory --cpus 1 --nic1 nat --nictype1 virtio --nic2 intnet --nictype2 virtio --intnet2 "$Name-network" --boot1 disk
        if ($isClient) { Invoke-LabVBox modifyvm $vm --firmware efi }
        if ($role -eq 'monitor') { Invoke-LabVBox modifyvm $vm --nicpromisc2 allow-all }
        Invoke-LabVBox modifyvm $vm --natpf1 "ssh,tcp,127.0.0.1,$port,,22"
        Invoke-LabVBox storagectl $vm --name SATA --add sata --controller IntelAhci --portcount 2
        Invoke-LabVBox storageattach $vm --storagectl SATA --port 0 --device 0 --type hdd --medium $disk
        Invoke-LabVBox storageattach $vm --storagectl SATA --port 1 --device 0 --type dvddrive --medium $viso
        Invoke-LabVBox modifyvm $vm --uart1 0x3F8 4 --uartmode1 file (Join-Path $folder "console.log")
        Invoke-LabVBox startvm $vm --type headless
    }

    $sshOptions = @('-i',$identity,'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=4',
                    '-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=`"$knownHosts`"")
    function Invoke-LabGuest {
        param([string]$Role, [string]$Command)
        Invoke-LabNative ssh.exe ($sshOptions + @('-p',"$($ports[$Role])",'ids@127.0.0.1',$Command))
    }
    foreach ($role in $roles) {
        Write-Host "Waiting for $role SSH and cloud-init"
        $deadline = [datetime]::UtcNow.AddMinutes(6)
        do {
            # Keep retry diagnostics in an ignored log, including host-key errors.
            & ssh.exe @sshOptions -p $ports[$role] ids@127.0.0.1 true 2> (Join-Path $run "$role-ssh.log")
            $ready = $LASTEXITCODE -eq 0
            if (-not $ready) { Start-Sleep -Seconds 4 }
        } until ($ready -or [datetime]::UtcNow -ge $deadline)
        if (-not $ready) { throw "$role SSH did not become ready. See $run/$role-ssh.log and the VM console." }
        $labInterface = if ($role -eq 'client') { 'eth1' } else { 'enp0s8' }
        Invoke-LabGuest $role "cloud-init status --wait && ip -4 addr show dev $labInterface | grep -F '$($addresses[$role])/24'"
    }

    Invoke-LabGuest server 'sudo apt-get update && sudo apt-get install -y nginx && sudo systemctl enable --now nginx'
    Invoke-LabGuest monitor 'sudo apt-get update && sudo apt-get install -y tcpdump libpcap-dev && mkdir -p ~/AI-Network-IDS/deployment ~/runtime'
    $deployFiles = @('setup_monitor.sh','capture_packets.sh','export_java_flows.py','ai-lab-capture.service.in','ai-flow-monitor.service.in') |
        ForEach-Object { Join-Path $PSScriptRoot $_ }
    Invoke-LabNative scp.exe ($sshOptions + @('-P',"$($ports.monitor)") + $deployFiles + @('ids@127.0.0.1:AI-Network-IDS/deployment/'))
    Invoke-LabNative scp.exe ($sshOptions + @('-P',"$($ports.monitor)",$runtime,'ids@127.0.0.1:runtime/runtime.tar.gz'))
    Invoke-LabGuest monitor 'set -e; tar -xzf ~/runtime/runtime.tar.gz -C ~/runtime; cd ~/AI-Network-IDS; bash deployment/setup_monitor.sh enp0s8 ~/runtime/jdk8 ~/runtime/upstream; sudo install -m 0644 deployment/generated/*.service /etc/systemd/system/; sudo systemctl daemon-reload; sudo systemctl enable --now ai-flow-monitor; systemctl is-active ai-lab-capture ai-flow-monitor'

    $settings = Join-Path $run 'settings.json'
    $env:IDS_BOOTSTRAP_SETTINGS = $settings
    $env:IDS_BOOTSTRAP_MONITOR_PORT = "$($ports.monitor)"
    $env:IDS_BOOTSTRAP_DASHBOARD_PORT = "$DashboardPort"
    @"
import json, os
from pathlib import Path
import yaml
p = Path(os.environ['IDS_BOOTSTRAP_SETTINGS'])
config = yaml.safe_load(Path('config/settings.yaml').read_text(encoding='utf-8-sig'))
config['monitor'].update(ssh_port=int(os.environ['IDS_BOOTSTRAP_MONITOR_PORT']), ssh_user='ids', ssh_key=str(p.parent/'lab_key'), known_hosts=str(p.parent/'known_hosts'), remote_dir='/home/ids/AI-Network-IDS/live', capture_clock_utc=True)
config['logging']['directory'] = str(p.parent/'logs')
config['database']['path'] = str(p.parent/'flows.db')
config['dashboard']['port'] = int(os.environ['IDS_BOOTSTRAP_DASHBOARD_PORT'])
p.write_text(json.dumps(config,indent=2),encoding='utf-8')
"@ | & $python -
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate the isolated IDS configuration.' }
    $env:IDS_CONFIG_PATH = $settings
    Invoke-LabNative $python @('main.py','--check-only')
    Invoke-LabGuest client 'busybox wget -T 10 -O /dev/null http://10.10.50.20/'
    Invoke-LabNative $python @('-m','deployment.verify_bootstrap')
    Write-Host "Lab ready. Start this isolated IDS with:"
    Write-Host "`$env:IDS_CONFIG_PATH = '$($settings.Replace("'","''"))'"
    Write-Host '.\start.bat'
    Write-Host "Dashboard: http://127.0.0.1:$DashboardPort"
} finally {
    $env:IDS_CONFIG_PATH = $previousConfig
    Pop-Location
}
