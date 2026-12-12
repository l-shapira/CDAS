/**
 * CDAS Operator Remediation & Guidance Engine.
 *
 * Ensures CDAS never fails silently or abandons the user when Docker,
 * container containment, or security scanners are missing.
 * Provides clear, friendly, platform-specific onboarding instructions
 * for Windows, macOS, and Linux.
 */

export interface OperatorRemediationGuide {
  issue: "DOCKER_NOT_INSTALLED" | "DOCKER_DAEMON_NOT_RUNNING" | "IMAGE_NOT_PULLED" | "DATABASE_MISSING" | "PERMISSION_DENIED";
  summary: string;
  whyThisMatters: string;
  platform: "windows" | "darwin" | "linux";
  stepByStepInstructions: string[];
  copyPasteCommands: string[];
  verificationCommand: string;
}

export function generateDockerRemediationGuide(
  platform: "windows" | "darwin" | "linux",
  issue: "DOCKER_NOT_INSTALLED" | "DOCKER_DAEMON_NOT_RUNNING"
): OperatorRemediationGuide {
  if (platform === "windows") {
    return {
      issue,
      summary:
        issue === "DOCKER_NOT_INSTALLED"
          ? "Docker is not installed on this Windows computer."
          : "Docker Desktop is installed but is not currently running.",
      whyThisMatters:
        "CDAS runs security scanners (Gitleaks, Trivy, OSV, etc.) inside isolated Docker containers to protect your computer from untrusted repository code. Without Docker, security scans cannot safely execute.",
      platform: "windows",
      stepByStepInstructions:
        issue === "DOCKER_NOT_INSTALLED"
          ? [
              "1. Download Docker Desktop for Windows from: https://www.docker.com/products/docker-desktop/",
              "2. Run the installer ('Docker Desktop Installer.exe').",
              "3. Ensure the 'Use WSL 2 instead of Hyper-V' option is checked during setup.",
              "4. Restart your computer if prompted by the installer.",
              "5. Open 'Docker Desktop' from the Windows Start menu.",
              "6. Wait until the Docker whale icon in the bottom-right taskbar tray shows 'Engine running' (green).",
            ]
          : [
              "1. Open the Windows Start menu and search for 'Docker Desktop'.",
              "2. Click to start Docker Desktop.",
              "3. Look for the whale icon in the Windows taskbar tray (bottom right).",
              "4. Wait about 30-60 seconds until the status shows 'Engine running' (green).",
            ],
      copyPasteCommands: ["docker --version", "docker ps"],
      verificationCommand: "npm run cdas:check-environment",
    };
  } else if (platform === "darwin") {
    return {
      issue,
      summary: "Docker Desktop is required on macOS.",
      whyThisMatters:
        "CDAS uses isolated containers to safely execute third-party security scanners without modifying your Mac.",
      platform: "darwin",
      stepByStepInstructions: [
        "1. Download Docker Desktop from: https://www.docker.com/products/docker-desktop/ (choose Apple Silicon or Intel depending on your Mac).",
        "2. Open the downloaded .dmg file and drag Docker to your Applications folder.",
        "3. Launch Docker from Applications.",
        "4. Complete the initial setup and wait for the status to show 'Docker Desktop is running'.",
      ],
      copyPasteCommands: ["docker info"],
      verificationCommand: "npm run cdas:check-environment",
    };
  } else {
    return {
      issue,
      summary: "Docker Engine is required on Linux.",
      whyThisMatters:
        "CDAS uses isolated containers to safely execute third-party security scanners.",
      platform: "linux",
      stepByStepInstructions: [
        "1. Install Docker Engine via your package manager: 'sudo apt-get install docker-ce docker-ce-cli containerd.io'",
        "2. Start the Docker service: 'sudo systemctl start docker'",
        "3. Add your current user to the docker group: 'sudo usermod -aG docker $USER'",
        "4. Log out and log back in (or run 'newgrp docker').",
      ],
      copyPasteCommands: ["sudo systemctl status docker", "docker ps"],
      verificationCommand: "npm run cdas:check-environment",
    };
  }
}

export function formatRemediationBox(guide: OperatorRemediationGuide): string {
  const divider = "=".repeat(78);
  const lines = [
    divider,
    `[CDAS OPERATOR REMEDIATION REQUIRED: ${guide.issue}]`,
    guide.summary,
    "",
    "WHY THIS MATTERS:",
    guide.whyThisMatters,
    "",
    "HOW TO RESOLVE (STEP-BY-STEP):",
    ...guide.stepByStepInstructions.map((s) => `  ${s}`),
    "",
    "COMMANDS TO VERIFY:",
    ...guide.copyPasteCommands.map((c) => `  $ ${c}`),
    divider,
  ];
  return lines.join("\n");
}
