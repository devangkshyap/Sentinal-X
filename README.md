# Sentinal X — AI-Powered Web Application Security Scanner

## Overview

**Sentinal X** is an AI-powered web application security and vulnerability assessment platform designed to simplify and automate security assessments.

The platform combines vulnerability detection, attack surface analysis, artificial intelligence, real-time monitoring, and comprehensive security reporting within a unified interface.

Sentinal X aims to help cybersecurity students, security professionals, developers, and researchers identify potential security risks and improve application security through responsible and authorized assessments.

## Key Features

- **Automated Security Assessment** — Identifies potential web application security vulnerabilities.
- **Attack Surface Analysis** — Provides visibility into application exposure.
- **AI-Powered Security Insights** — Uses local AI models to assist with security findings and recommendations.
- **Real-Time Monitoring** — Displays live scan progress and module status.
- **Interactive Dashboard** — Presents security findings through a modern interface.
- **Severity Classification** — Categorizes vulnerabilities according to their severity.
- **Security Reporting** — Generates structured PDF and JSON reports.
- **Scan History** — Maintains previous assessment records and findings.
- **WebSocket Integration** — Supports real-time communication between frontend and backend.
- **Local AI Integration** — Supports Ollama for local AI processing.
- **Modular Architecture** — Designed for maintainability and future expansion.

## Technology Stack

| Category | Technology |
|---|---|
| Frontend | React, Vite, JavaScript |
| Backend | Python, Flask |
| Artificial Intelligence | Ollama, Qwen3 |
| Real-Time Communication | WebSocket, Socket.IO |
| Reporting | PDF, JSON |
| Testing | Pytest |
| Version Control | Git, GitHub |

## System Architecture

Sentinal X follows a modular architecture consisting of:

- Frontend dashboard and user interface
- Backend API and application services
- Security assessment modules
- AI analysis and recommendation layer
- Real-time event communication
- Report generation and findings management

## Installation and Setup

### Prerequisites

Ensure the following software is installed:

| Software | Requirement |
|---|---|
| Python | 3.12 recommended |
| Node.js | Supported LTS version |
| npm | Compatible version |
| Git | Latest stable version |
| Ollama | For local AI functionality |
| Redis | Optional, depending on configuration |

### 1. Clone the Repository

Clone the repository using the HTTPS URL available under the GitHub Code button.

Navigate to the project directory after cloning.

### 2. Create a Python Virtual Environment

```bash
python -m venv .venv
```

Activate the virtual environment on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

For Linux or macOS:

```bash
source .venv/bin/activate
```

### 3. Install Python Dependencies

From the directory containing `pyproject.toml`, install the project dependencies:

```bash
python -m pip install --upgrade pip
pip install -e .
```

### 4. Environment Configuration

Configure the environment variables according to the project's configuration requirements.

Store credentials, API keys, and service configuration in a local `.env` file.

Never commit sensitive environment variables to GitHub.

### 5. Configure Ollama

Download and install Ollama from:

https://ollama.com/download

The project uses Ollama for local AI-assisted analysis, with support for the Qwen3 model family.

Default Ollama API endpoint:

```text
http://localhost:11434
```

Ensure that the configured AI model is available and the Ollama service is running before using AI-related features.

### 6. Frontend Configuration

Navigate to the frontend directory containing `package.json`.

Install the frontend dependencies:

```bash
npm install
```

Start the frontend development server:

```bash
npm run dev
```

### 7. Backend Configuration

Configure the backend using the project's documented application entry point and environment settings.

Ensure that the frontend API URL matches the backend configuration.

### 8. Redis Configuration (Optional)

Redis may be used for background services, caching, and task management, depending on the application configuration.

Configure Redis only if required by the enabled services.

## Testing

Sentinal X uses Pytest for backend testing and regression validation.

The test suite covers areas such as:

- Backend functionality
- Security hardening
- Module integration
- API functionality
- Report generation
- Error handling
- Application stability

## Security Reporting

Sentinal X supports the following report formats:

### PDF Reports

Human-readable security assessment reports containing vulnerability summaries, severity classifications, findings, and remediation recommendations.

### JSON Reports

Structured assessment data suitable for programmatic analysis, integration, and further processing.

## Project Screenshots

Screenshots will be added to demonstrate the following interfaces:

- Main Dashboard
- Scan Orbit
- Real-Time Monitoring
- Vulnerability Findings
- Scan History
- Security Reports

## Project Objectives

- Simplify web application security assessments.
- Reduce repetitive manual security tasks.
- Improve visibility into potential security risks.
- Provide actionable remediation recommendations.
- Integrate artificial intelligence with cybersecurity workflows.
- Support responsible and defensive security research.

## Future Enhancements

- Enhanced AI-assisted vulnerability analysis
- Improved dashboard analytics
- Advanced report customization
- Improved application performance
- Expanded defensive security integrations
- Enhanced documentation
- Containerized deployment
- Improved cross-platform compatibility

## Security and Privacy

Sentinal X encourages responsible security practices.

- Never expose API keys or credentials.
- Keep environment configuration files private.
- Protect confidential assessment data.
- Avoid publishing sensitive security findings.
- Obtain explicit authorization before assessing any application.

## Legal Disclaimer

Sentinal X is developed for educational purposes, defensive cybersecurity research, and authorized security assessments.

Users must obtain explicit permission from the system owner before conducting any security assessment.

The developer is not responsible for unauthorized use, misuse, or damage resulting from the use of this software.

## Contributing

Suggestions, bug reports, documentation improvements, and responsible contributions are welcome.

Use GitHub Issues to report bugs or suggest improvements.

## Author

**Devang Kashyap**

Computer Science Engineering Student | Cybersecurity Enthusiast

GitHub: https://github.com/devangkshyap

## Project Status

Sentinal X is under active development and continuous improvement.

---

**Sentinal X — AI-Assisted Security Assessment for a Safer Digital Environment.**

If you find this project useful, consider giving the repository a star.
