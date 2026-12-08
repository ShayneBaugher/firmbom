# Driver for corpus B Buildroot builds (runs in background; logs under D:\firmbom-bench\corpora\B\br\logs).
param([switch]$SkipSource)
$ErrorActionPreference = 'Continue'
$root = 'D:\firmbom-bench\corpora\B\br'
$logs = Join-Path $root 'logs'
foreach ($d in @("$root\dl", "$root\ccache", "$root\out", $logs)) { New-Item -ItemType Directory -Force $d | Out-Null }
$ctx = 'D:\firmbom-work\to5\bench\docker\B'
$cfgs = @('qemu_arm_versatile','qemu_aarch64_virt','qemu_mips32r2_malta','qemu_mips32r2el_malta',
          'qemu_x86_64','qemu_riscv64_virt','qemu_ppc_g3beige','qemu_arm_vexpress')

"$(Get-Date -Format s) build image" | Out-File -Append (Join-Path $logs 'driver.log') -Encoding utf8
docker build -t firmbom-b-builder $ctx *>> (Join-Path $logs 'image-build.log')
if ($LASTEXITCODE -ne 0) { "image build failed" | Out-File -Append (Join-Path $logs 'driver.log'); exit 1 }

function Run-Cfg([string]$cfg, [string]$mode) {
  $log = Join-Path $logs "$cfg.$mode.log"
  "$(Get-Date -Format s) start $cfg $mode" | Out-File -Append (Join-Path $logs 'driver.log') -Encoding utf8
  docker run --rm -e BR_JOBS=3 -v firmbom-b-work:/work -v "${root}\dl:/dl" -v "${root}\ccache:/ccache" -v "${root}\out:/out" `
    firmbom-b-builder $cfg $mode *> $log
  $rc = $LASTEXITCODE
  "$(Get-Date -Format s) end $cfg $mode rc=$rc" | Out-File -Append (Join-Path $logs 'driver.log') -Encoding utf8
  return $rc
}

# 1. serial source pre-fetch so the two build lanes never race on the download cache
#    (skipped with -SkipSource once the sources are in the cache; the build trees in volume firmbom-b-work resume)
if (-not $SkipSource) { foreach ($c in $cfgs) { Run-Cfg $c 'source' | Out-Null } }

# 2. two lanes, four configs each
$laneA = { param($list, $root, $logs)
  foreach ($c in $list) {
    $log = Join-Path $logs "$c.build.log"
    docker run --rm -e BR_JOBS=3 -v firmbom-b-work:/work -v "${root}\dl:/dl" -v "${root}\ccache:/ccache" -v "${root}\out:/out" `
      firmbom-b-builder $c build *> $log
    "$(Get-Date -Format s) end $c build rc=$LASTEXITCODE" | Out-File -Append (Join-Path $logs 'driver.log') -Encoding utf8
  }
}
$a = @($cfgs[0], $cfgs[2], $cfgs[4], $cfgs[6])
$b = @($cfgs[1], $cfgs[3], $cfgs[5], $cfgs[7])
$j1 = Start-Job -ScriptBlock $laneA -ArgumentList $a, $root, $logs
$j2 = Start-Job -ScriptBlock $laneA -ArgumentList $b, $root, $logs
Wait-Job $j1, $j2 | Out-Null
"$(Get-Date -Format s) all lanes finished" | Out-File -Append (Join-Path $logs 'driver.log') -Encoding utf8
