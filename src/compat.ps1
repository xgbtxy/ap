$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$root = $PWD.Path
$properties = @($PSVersionTable.PSVersion.ToString(), [Environment]::OSVersion.Version.ToString(), [Text.Encoding]::Default.CodePage, [Console]::OutputEncoding.CodePage)
[IO.File]::WriteAllText([IO.Path]::Combine($root, 'environment.txt'), ($properties -join '|'))
$Value = @([ordered]@{
    label = '交付成功🌲'
    payload = @{ batch = @{ row = [ordered]@{ units = 14; active = $true; note = $null } } }
})
$Path = [IO.Path]::Combine($root, 'native.json')
# WRITE_NATIVE
$Path = [IO.Path]::Combine($root, 'explicit.json')
# WRITE_EXPLICIT
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText([IO.Path]::Combine($root,'shallow.json'), (ConvertTo-Json -InputObject $Value -Compress), $utf8)
[IO.File]::WriteAllText([IO.Path]::Combine($root,'pipeline.json'), ($Value | ConvertTo-Json -Depth 32 -Compress), $utf8)
[IO.File]::WriteAllText([IO.Path]::Combine($root,'bom.json'), (ConvertTo-Json -InputObject $Value -Depth 32 -Compress), [Text.UTF8Encoding]::new($true))
