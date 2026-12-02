### Example results

```none
services to be switched to Disabled: 104
running services: 92, processes: 141, used RAM: 4.72 GB
```
after running the program:
```
services to be switched to Disabled: 18
running services: 73, processes: 125, used RAM: 4.69 GB
```
after reboot:
```
services to be switched to Disabled: 7
running services: 68, processes: 117, used RAM: 4.1 GB
```

### Modes

#### Local

TODO

#### Remote

1. generate SSH keys
    ```console
    $ ssh-keygen -t ed25519 -N "" -C <key-name-of-your-choice> -f key/<key-name-of-your-choice>
    ```
2. store `<key-name-of-your-choice>.pub` file in `C:\ProgramData\ssh\administrators_authorized_keys`
3. install and enable OpenSSH
    ```powershell
    Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
    Set-Service -Name sshd -StartupType Automatic
    Start-Service -Name sshd
    Get-Service -Name sshd

    $file = Join-Path "$env:ProgramData\ssh\administrators_authorized_keys"
    icacls.exe $file /inheritance:r /grant:r "*S-1-5-32-544:F" /grant:r "*S-1-5-18:F"
    Restart-Service sshd
    ```
4. use the tool with params to be interpolated into SSH command string
    ```console
    $ rake
    $ rake services'[<Windows username>@<IP or hostname> -i key/<key-name-of-your-choice>]'
    ```
