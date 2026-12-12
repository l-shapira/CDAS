#!/bin/sh
set -eu

explicit_config=0
config_path=
if [ "${1-}" = "--config" ]; then
  shift
  config_path=${1-}
  if [ -z "$config_path" ]; then echo "cdas-npm: --config requires an absolute path" >&2; exit 2; fi
  shift
  explicit_config=1
else
  config_path=${CDAS_CONFIG-}
  if [ -n "$config_path" ]; then explicit_config=1; fi
fi
if [ -z "$config_path" ]; then
  case "$(uname -s)" in
    Darwin) config_path="$HOME/Library/Application Support/CDAS/config.json" ;;
    *)
      case "${XDG_CONFIG_HOME-}" in /*) config_base=$XDG_CONFIG_HOME ;; *) config_base="$HOME/.config" ;; esac
      config_path="$config_base/cdas/config.json"
      ;;
  esac
fi
case "$config_path" in /*) ;; *) echo "cdas-npm: config path must be absolute: $config_path" >&2; exit 2 ;; esac
if [ "$explicit_config" -eq 1 ] && [ ! -f "$config_path" ]; then echo "cdas-npm: explicit config does not exist: $config_path" >&2; exit 2; fi

# Read and validate the same required config fields as the Windows wrapper before creating cache paths.
# Python runs with bytecode disabled and creates no files.
config_values=$(PYTHONDONTWRITEBYTECODE=1 python3 -c '
import json, os, sys
p = sys.argv[1]
d = {}
if os.path.isfile(p):
    with open(p, encoding="utf-8") as config_file:
        d = json.load(config_file)
    if not isinstance(d, dict) or d.get("schema") not in ("cdas.config.v1", "das.config.v1") or not isinstance(d.get("memory_dir"), str) or not d["memory_dir"] or not os.path.isabs(d["memory_dir"]):
        raise SystemExit("cdas-npm: invalid config: expected schema cdas.config.v1 and an absolute memory_dir")
    if d.get("temp_dir") is not None and (not isinstance(d["temp_dir"], str) or not os.path.isabs(d["temp_dir"])):
        raise SystemExit("cdas-npm: config temp_dir must be absolute")
    configured_cache = d.get("cache_root", d.get("cache_dir", ""))
    if configured_cache is not None and not isinstance(configured_cache, str):
        raise SystemExit("cdas-npm: config cache_root/cache_dir must be a string")
print(d.get("temp_dir", ""))
print(d.get("cache_root", d.get("cache_dir", "")))
' "$config_path") || { echo "cdas-npm: cannot read or validate selected config: $config_path" >&2; exit 2; }
config_temp=$(printf '%s\n' "$config_values" | sed -n '1p')
config_cache=$(printf '%s\n' "$config_values" | sed -n '2p')
temp_root=${config_temp:-${CDAS_TEMP_DIR-}}
if [ -z "$temp_root" ]; then
  case "$(uname -s)" in
    Darwin) temp_root="$HOME/Library/Application Support/CDAS/temp" ;;
    *)
      case "${XDG_DATA_HOME-}" in /*) data_base=$XDG_DATA_HOME ;; *) data_base="$HOME/.local/share" ;; esac
      temp_root="$data_base/cdas/temp"
      ;;
  esac
fi
case "$temp_root" in /*) ;; *) echo "cdas-npm: selected temp directory must be absolute: $temp_root" >&2; exit 2 ;; esac
mkdir -p "$temp_root"
if [ -n "$config_cache" ]; then
  case "$config_cache" in /*) cache_root=$config_cache ;; *) cache_root=$(dirname "$config_path")/$config_cache ;; esac
else
  cache_root=${CDAS_CACHE_ROOT:-$temp_root/cache}
fi
node_cache=$temp_root/node-compile-cache
npm_cache=$temp_root/npm-cache
mkdir -p "$cache_root" "$node_cache" "$npm_cache" "$cache_root/nuget/packages" "$cache_root/dotnet-cli"
if [ -f "$config_path" ]; then export CDAS_CONFIG="$config_path"; else unset CDAS_CONFIG || true; fi
export CDAS_TEMP_DIR="$temp_root" CDAS_CACHE_ROOT="$cache_root"
export TEMP="$temp_root" TMP="$temp_root" TMPDIR="$temp_root" NODE_COMPILE_CACHE="$node_cache"
export npm_config_cache="$npm_cache" NUGET_PACKAGES="$cache_root/nuget/packages" DOTNET_CLI_HOME="$cache_root/dotnet-cli"
exec npm "$@"
