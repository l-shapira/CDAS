# Codebase Deep Analysis System (CDAS)
For: C# (.Net SDK or ASP.Net), C++, Node.JS/Javascript, Python

CDAS is a code-review tool you connect to an AI assistant. Give it the path to a project and it can inventory the source, explain what the project needs to build and test, and save a report of what it found. Where the environment supports it, CDAS can also run builds and tests with your approval. 


It's meant to do an environment discovery of your codebase, do a static code check, a runtime code check in a docker container with no network, and an adversarial code review to check for holes in your codebase that could be vulnerabilities. The report shows which checks ran, which were blocked, and what evidence they produced.

CDAS runs as a local Model Context Protocol (MCP) server. Your AI client starts it on the machine that can see the project files. You work from the client's chat instead of launching a separate CDAS window.

This is my answer to the AI-DLC. While it may not have the performance efficiency of an 11 model agentic AI checkout, it should do everything you need it to do so you can verify your code and carry on with confidence.

## Get started

1. Download or clone this repository. Open a terminal in the folder containing `package.json`.
2. Install Docker, Git and Node.js 24 LTS with npm. Use an x64 Windows or Linux setup for the documented installation.
3. Follow the [installation and connection guide](user_guide.md) for your client. It covers Codex, Claude, Gemini, VS Code with GitHub Copilot, Grok Build, and Mistral Vibe, plus the requirements for browser-based connectors.
4. In a new chat, ask your client to run `cdas_get_status` with `interactive_setup: true`. Then give it the absolute path to a project you want to review.

Docker is needed for supported sandboxed builds and tests. You can start with source review and environment planning using only Git and Node.js.
