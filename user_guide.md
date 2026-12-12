# CDAS user guide

CDAS stands for Codebase Deep Analysis System. The MCP client is the app you talk to. The CDAS server is the program the client launches to read a local project and carry out review tasks. Configure the client that runs on the machine with access to your checkout.

## 1. Install CDAS

Install Git and an x64 build of Node.js 24 LTS, with npm. This guide uses Windows x64 and Linux x64, the architectures declared in the npm workspace. Use the same execution host for Node, CDAS, and the projects you review. Windows users who run their AI client in WSL should follow the Linux instructions inside WSL and use paths visible there.

Download or clone this repository, then open a terminal in the directory containing the root `package.json`. The examples use `E:/apps/cdas` on Windows and `/home/you/apps/cdas` on Linux. Substitute your actual paths. Choose a separate writable directory for CDAS cache, logs, workspaces, and reports.

### Windows PowerShell

```powershell
Set-Location 'E:/apps/cdas'
New-Item -ItemType Directory -Force 'E:/cdas-data' | Out-Null
$env:CDAS_TEMP_DIR = 'E:/cdas-data'
node --version
npm.cmd --version
git --version
npm.cmd ci
npm.cmd run typecheck
Get-Command node.exe | Select-Object -ExpandProperty Source
```

### Linux or WSL

```sh
cd /home/you/apps/cdas
mkdir -p /home/you/cdas-data
export CDAS_TEMP_DIR=/home/you/cdas-data
node --version
npm --version
git --version
npm ci
npm run typecheck
command -v node
```

The build command creates `packages/mcp/dist/main.js`, the MCP entry point. Keep the checkout and its installed dependencies together. The DEDE runtime is included in the npm workspace.

For supported sandboxed builds and tests, install and start Docker with a Linux container engine. Check that `docker info` works in the same environment as your AI client. Install Git and Node first even if you plan to use Docker.

### Optional C# analysis helper

Install the .NET 8 SDK. From the project directory, set a separate cache for the helper and run its build. The first build may need network access to restore the pinned NuGet packages.

```powershell
$env:CDAS_CACHE_ROOT = 'E:/cdas-data/dotnet-cache'
New-Item -ItemType Directory -Force $env:CDAS_CACHE_ROOT | Out-Null
$env:NUGET_PACKAGES = Join-Path $env:CDAS_CACHE_ROOT 'packages'
$env:DOTNET_CLI_HOME = Join-Path $env:CDAS_CACHE_ROOT 'sdk'
npm.cmd run build:roslyn
```

```sh
export CDAS_CACHE_ROOT=/home/you/cdas-data/dotnet-cache
mkdir -p "$CDAS_CACHE_ROOT"
export NUGET_PACKAGES="$CDAS_CACHE_ROOT/packages"
export DOTNET_CLI_HOME="$CDAS_CACHE_ROOT/sdk"
npm run build:roslyn
```

## 2. Set the launch paths

Use the absolute path printed by `Get-Command node.exe` or `command -v node`. Set `CDAS_TEMP_DIR` in the MCP client configuration so it also applies when you open the client from a desktop shortcut.

The examples below use these values. Replace each with the equivalent on your machine.

| Setting | Example |
| --- | --- |
| Node executable | `C:/Program Files/nodejs/node.exe` |
| Server entry point | `E:/apps/cdas/packages/mcp/dist/main.js` |
| CDAS data directory | `E:/cdas-data` |
| Example project to review | `E:/projects/example` |

Forward slashes in Windows paths work in these examples and avoid JSON escaping. When editing an existing JSON or TOML file, add the CDAS entry to the existing server list and keep the other entries.

## 3. Connect an AI client

If the client is already installed, skip to its configuration below. Install only the clients you intend to use, then open a new terminal or restart the desktop app and complete its sign-in. In Windows PowerShell, use `npm.cmd` for the npm commands if script execution is disabled.

| Client | Installation |
| --- | --- |
| Codex CLI | Use the Windows or Linux installer or the npm option. [Install Codex](https://developers.openai.com/codex/cli) |
| Claude Code | On Windows, run `winget install Anthropic.ClaudeCode`. On Linux, use Anthropic's installer or package-manager instructions. [Install Claude Code](https://code.claude.com/docs/en/setup) |
| Claude Desktop | Download the desktop app for your platform and sign in. [Claude Desktop setup](https://code.claude.com/docs/en/desktop-quickstart) |
| Gemini CLI | Run `npm install -g @google/gemini-cli`, then launch `gemini` and complete sign-in. [Install Gemini CLI](https://geminicli.com/docs/get-started/installation/) |
| VS Code with GitHub Copilot | Install VS Code, open Chat, and set up a Copilot account. [VS Code Copilot setup](https://code.visualstudio.com/docs/copilot/setup) |
| GitHub Copilot CLI | Run `npm install -g @github/copilot`, then launch `copilot` and sign in. [Install Copilot CLI](https://docs.github.com/en/copilot/get-started/cli-quickstart) |
| Grok Build | Select your OS in the official installer instructions, then start `grok` or open the desktop client and sign in. [Install Grok Build](https://docs.grok.com/build/overview) |
| Mistral Vibe Code CLI | Install `uv`, run `uv tool install --python 3.14 mistral-vibe`, then launch `vibe` and complete its setup. [Install Mistral Vibe](https://docs.mistral.ai/vibe/code/cli) |

### OpenAI Codex CLI or IDE extension

In PowerShell or a terminal, register the server and confirm it appears in the list.

```text
codex mcp add cdas --env "CDAS_TEMP_DIR=E:/cdas-data" -- "C:/Program Files/nodejs/node.exe" "E:/apps/cdas/packages/mcp/dist/main.js"
codex mcp list
```

You can also add the equivalent entry in `~/.codex/config.toml`.

```toml
[mcp_servers.cdas]
command = "C:/Program Files/nodejs/node.exe"
args = ["E:/apps/cdas/packages/mcp/dist/main.js"]
env = { CDAS_TEMP_DIR = "E:/cdas-data" }
```

In the IDE extension, open the gear menu, select **MCP servers**, then **Add server**, and choose **STDIO**. Enter the executable and arguments and use the same environment setting. Restart the extension after saving. In the CLI, start a new session and use `/mcp` to check the connection. [OpenAI Codex MCP documentation](https://developers.openai.com/codex/mcp)

### Anthropic Claude Code

Run this outside an active Claude Code session. User scope makes the server available across your local projects.

```text
claude mcp add --transport stdio --scope user --env "CDAS_TEMP_DIR=E:/cdas-data" cdas -- "C:/Program Files/nodejs/node.exe" "E:/apps/cdas/packages/mcp/dist/main.js"
claude mcp list
```

Start Claude Code and use `/mcp` to check the server. For a single current project, choose local scope instead of user scope. [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp)

### Anthropic Claude Desktop

Open **Settings → Developer → Edit Config**. Common locations are `%APPDATA%/Claude/claude_desktop_config.json` on Windows and `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS. Save the shared JSON entry below and quit and reopen Claude Desktop. Confirm that CDAS appears in the tools menu. [Connecting a local MCP server to Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers)

### Google Gemini CLI

Run the following with your actual paths. The user scope saves the entry in `~/.gemini/settings.json`. You can also add the shared JSON entry below to that file or to a project's `.gemini/settings.json`.

```text
gemini mcp add --scope user --transport stdio -e "CDAS_TEMP_DIR=E:/cdas-data" cdas "C:/Program Files/nodejs/node.exe" "E:/apps/cdas/packages/mcp/dist/main.js"
gemini mcp list
```

Open a new Gemini CLI session and use `/mcp list`. Approve the workspace if Gemini requires it. [Gemini CLI MCP documentation](https://geminicli.com/docs/tools/mcp-server/)

### GitHub Copilot in Visual Studio Code

In the project you want to review, open or create `.vscode/mcp.json`. For a user-level configuration, use the Command Palette command **MCP: Open User Configuration**. VS Code uses the top-level key `servers`.

```json
{
  "servers": {
    "cdas": {
      "type": "stdio",
      "command": "C:/Program Files/nodejs/node.exe",
      "args": ["E:/apps/cdas/packages/mcp/dist/main.js"],
      "env": { "CDAS_TEMP_DIR": "E:/cdas-data" }
    }
  }
}
```

Run **MCP: List Servers** from the Command Palette and start CDAS if needed. Approve the server when prompted, then open Copilot Chat and check the tools menu in an agent session. In a remote workspace, ensure the server paths match the machine that VS Code uses to launch the configuration. [VS Code MCP documentation](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers)

### GitHub Copilot CLI

Register the server from the terminal. Copilot saves it in `~/.copilot/mcp-config.json`. In an interactive session, `/mcp add` opens a form with the same settings.

```text
copilot mcp add --env "CDAS_TEMP_DIR=E:/cdas-data" cdas -- "C:/Program Files/nodejs/node.exe" "E:/apps/cdas/packages/mcp/dist/main.js"
```

Start a new Copilot session and ask it to call `cdas_get_status`. [GitHub Copilot CLI MCP documentation](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers)

### Grok Build local client

Add the shared JSON entry below to the local `mcp.json` used by your Grok Build installation. The local configuration paths described by the current client documentation are `.cursor/mcp.json` in a project and `~/.cursor/mcp.json` for user-wide settings. Reload the client and check the server in its MCP settings. Use the local client to review folders on your workstation. [Grok Build MCP documentation](https://docs.grok.com/build/agents-window/mcp)

For the Grok Terminal UI, add the Codex TOML example above to `~/.grok/config.toml` using the same `[mcp_servers.cdas]` section. Use `grok mcp doctor` or `/mcps` inside the Terminal UI to verify the connection. [Grok Terminal UI MCP documentation](https://docs.grok.com/build/features/mcp-servers)

### Mistral Vibe Code CLI

```text
vibe mcp add cdas --transport stdio --command "C:/Program Files/nodejs/node.exe" --arg "E:/apps/cdas/packages/mcp/dist/main.js" --env "CDAS_TEMP_DIR=E:/cdas-data"
```

Open a new Vibe session, check the MCP configuration with `/mcp`, and allow the tools you plan to use. The command writes to your user configuration. [Mistral Vibe MCP documentation](https://docs.mistral.ai/vibe/code/cli/mcp-servers)

### Other model providers

If you use a DeepSeek or Llama model through a client that supports MCP tools and can launch a local stdio server, register CDAS in that client using the same executable, entry point, and data directory. The model provider and its API credentials are configured in the client. CDAS uses the client's MCP connection and needs no credentials for the model itself.

### Shared JSON entry for local clients

Use this for Claude Desktop, Gemini CLI, Grok Build, or another client whose configuration accepts a local `mcpServers` entry. Where a client infers the transport from `command` and rejects `type`, omit only the `type` setting. Save the file and restart or reload the client.

```json
{
  "mcpServers": {
    "cdas": {
      "type": "stdio",
      "command": "C:/Program Files/nodejs/node.exe",
      "args": ["E:/apps/cdas/packages/mcp/dist/main.js"],
      "env": { "CDAS_TEMP_DIR": "E:/cdas-data" }
    }
  }
}
```

### ChatGPT web and Gemini web

This checkout supplies a local stdio server. Browser-based custom connectors require a compatible server URL, and CDAS ships without an HTTP listener. For a workstation checkout, use Codex or Gemini CLI above. If your organization already operates an authenticated HTTP MCP gateway for CDAS, the gateway must run where it can read the projects you intend to review.

- **ChatGPT web.** Open **Plugins**, select **Add custom MCP server**, enter the gateway URL and its authentication settings, then create and install the plugin. Start a new conversation and select it with `@`. Workspace permissions determine whether these controls are available. [ChatGPT custom MCP documentation](https://developers.openai.com/api/docs/guides/custom-mcp-server)
- **Gemini web.** Open **Settings → Connected Apps → Custom apps**. Add the gateway's MCP URL and follow the authentication prompts. Then select the app with `@`. Google imposes eligibility and account requirements for custom apps. [Gemini connected apps documentation](https://support.google.com/gemini/answer/17209137)

## 4. Confirm the first connection

1. Open a new session and ask the assistant to call `cdas_get_status` with `interactive_setup: true`. A working connection returns a structured status response with the build identity, DEDE distribution, and data-directory settings.
2. If the client displays a setup form, choose where CDAS stores review files and how it asks about downloads and build or test execution. Keep the data directory outside every project you review.
3. If the client cannot render the form, ask it to show the missing options and submit your choices using the status tool's `set` argument. Leave the NVD key file blank unless you already use one.
4. Use a source-only first request. For example, “Run CDAS Stage 0 and inventory for `E:/projects/example`. Show me the report path and any checks that couldn't run.” A build or test is a separate decision. The report indicates whether reviewed-project commands actually ran.

### Optional persistent configuration

Create a JSON file outside repositories you review. For example, save the following as `E:/cdas-data/config.json`. Add `"--config", "E:/cdas-data/config.json"` after the entry-point path in your MCP client's `args` list. Both paths in the file must be absolute. CDAS checks an explicit `--config` first, then `CDAS_CONFIG`, then its per-user configuration. For an NVD API key, use the setup option to point to a separate `nvd.env` file.

```json
{
  "schema": "cdas.config.v1",
  "memory_dir": "E:/cdas-data/memory",
  "temp_dir": "E:/cdas-data",
  "setup": {
    "dependency_source": "download_pinned",
    "downloads": "ask_each_time",
    "run_approval": "ask_each_time",
    "logging": "on"
  }
}
```

## 5. MCP command reference

CDAS exposes the following 40 tools to the connected MCP client. The client may display them as tools or commands. Some are specialized review operations; you only need to call the ones relevant to your task. Build and test tools run reviewed-project commands in an isolated container and require authorization.

| MCP command | What it does |
| --- | --- |
| `cdas_get_status` | Shows server status and configuration; can prompt for or save setup options. |
| `cdas_stage0_preflight` | Reads project and language configuration files and reports declarations before deeper review. |
| `cdas_inventory` | Creates a read-only inventory of languages, projects, endpoints, and build metadata. |
| `cdas_toolchain` | Inspects and manages CDAS toolchain images and component versions. |
| `cdas_environment_plan` | Previews detected build or test environments and their requirements. |
| `cdas_analyze_python` | Checks Python source for syntax, risky calls, and supported import/return relationships. |
| `cdas_get_context` | Gathers relevant changed files, symbols, callers, tests, policies, and known gaps for review. |
| `cdas_build` | Builds the reviewed project in an isolated container after authorization. |
| `cdas_test` | Runs the reviewed project's tests in an isolated container after authorization. |
| `cdas_trace_dataflow` | Traces data from sources to sensitive operations in supported JavaScript and TypeScript code. |
| `cdas_get_attack_graph` | Builds an attack graph showing entry points, data flow, checks, and side effects. |
| `cdas_challenge_plan` | Checks a structured project plan against requirements and supporting evidence. |
| `cdas_sandbox_status` | Inspects the project's sandbox declaration and Docker containment status. |
| `cdas_record_inception_snapshot` | Records a baseline snapshot of a project for later comparison. |
| `cdas_submission_report` | Reports on a proposed submission and returns an acknowledgement identifier. |
| `cdas_acknowledge_submission` | Acknowledges a reviewed submission using its identifier and report digest. |
| `cdas_mutate_request` | Generates controlled adversarial test cases from a declared project contract. |
| `cdas_replay_request` | Replays selected adversarial cases against their recorded baselines. |
| `cdas_test_contract` | Checks behavior against a declared contract. |
| `cdas_run_adversarial` | Runs applicable adversarial security checks against the project. |
| `cdas_test_authorization` | Tests authorization boundaries and access-control behavior. |
| `cdas_test_workflow` | Tests workflow and state-transition behavior. |
| `cdas_test_concurrency` | Tests concurrency-related behavior and race conditions. |
| `cdas_endpoint_coverage` | Assesses coverage of discovered application endpoints. |
| `cdas_test_webhooks` | Tests webhook handling and security behavior. |
| `cdas_test_transport` | Checks transport security configuration and behavior. |
| `cdas_test_buffer` | Checks supported C++ code for buffer-boundary risks. |
| `cdas_test_crash` | Runs crash-focused checks against declared behavior and baselines. |
| `cdas_test_offline_license` | Verifies offline license tokens against the project's trusted keys. |
| `cdas_validate_finding` | Validates a finding against its hypothesis, source revision, and scope. |
| `cdas_run_poc` | Runs a declared proof of concept in a contained sandbox and records evidence. |
| `cdas_chain_findings` | Checks whether findings can be linked into a bounded, authorized chain. |
| `cdas_evaluate_design` | Evaluates architecture constraints, complexity, failure paths, and design fitness. |
| `cdas_supply_chain_review` | Reviews dependencies and supply-chain risks using available approved scanners. |
| `cdas_request_human_decision` | Starts the formal human decision process for production release authorization. |
| `cdas_submit_human_decision` | Records a signed human release decision. |
| `cdas_verify_release_authorization` | Verifies a release authorization receipt. |
| `cdas_get_decision_receipt` | Retrieves an immutable decision receipt by identifier. |
| `cdas_revoke_decision` | Records an emergency revocation of a decision receipt. |
| `cdas_view_reports` | Reads CDAS reports and can launch the report viewer. |

## 6. Troubleshoot

| Symptom | What to check |
| --- | --- |
| The client cannot find Node | Use the full executable path from the installation step. Desktop apps may inherit a different PATH than a terminal. |
| The client cannot find `dist/main.js` | In the CDAS folder, run `npm ci` and `npm run typecheck` with `CDAS_TEMP_DIR` set. |
| The server exits during startup | Open the client's MCP output or logs. Check JSON syntax, confirm an explicit configuration exists, and verify that the storage directories are writable and absolute. |
| The server starts but no tools appear | Check the client’s server list, tool permissions, and local versus hosted execution mode. Restart the session after editing configuration. |
| Build or test waits for a decision | Review the exact action or dependency list in the client. Download approval and build or test approval are independent. |
| Docker checks are skipped or blocked | Run `docker info` on the client's host. Start the supported container engine and repeat only the requested operation. |
| The project path is missing | Use an absolute path visible to the server process. For WSL, use the Linux path even if the files are on a Windows drive. |

To update CDAS, stop or disconnect the server in your client, update the checkout, repeat `npm ci` and `npm run typecheck`, then start a new client session and check `cdas_get_status` again.

### Moving from an older checkout

Update custom MCP tool calls to the `cdas_` prefix, npm workspace imports to `@cdas/`, and environment variable names to the `CDAS_` prefix. The server still reads the earlier top-level user configuration schema and the report viewer accepts earlier report headings. Existing repository policy declarations need to be migrated to the `.cdas/` folder and their current `cdas.` schema identifiers before using the new checkout to review those projects. Keep signed approvals and archived reports as originally recorded.
