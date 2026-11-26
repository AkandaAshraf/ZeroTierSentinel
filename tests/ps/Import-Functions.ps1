<#
  Test helper. Returns a script block that defines the named functions taken
  from another script, without running that script. The installer and the
  launcher do real work when run, so their functions are lifted out by name:

      . (& .\Import-Functions.ps1 -ScriptPath ..\..\setup.ps1 -Names 'Protect-DataDir')
#>
param(
    [Parameter(Mandatory)][string]$ScriptPath,
    [Parameter(Mandatory)][string[]]$Names
)
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$null, [ref]$errors)
if ($errors -and $errors.Count) { throw "$ScriptPath does not parse: $($errors[0].Message)" }
$all = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
$wanted = @($all | Where-Object { $Names -contains $_.Name })
$missing = @($Names | Where-Object { $_ -notin @($wanted | ForEach-Object { $_.Name }) })
if ($missing.Count) { throw "not found in $(Split-Path $ScriptPath -Leaf): $($missing -join ', ')" }
[scriptblock]::Create((($wanted | ForEach-Object { $_.Extent.Text }) -join "`n"))
