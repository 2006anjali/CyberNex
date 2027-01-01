# CyberNex
### Advanced Network Security Assessment Platform

CyberNex is a web-based network security assessment platform built to scan TCP ports, identify network services, assess potential security exposures, and maintain scan history through an interactive dashboard.

## Features

- **Dashboard:** View scan statistics and recent network activity.
- **TCP Port Scanner:** Check the status of selected TCP ports.
- **Service Detection:** Identify available network services and banners.
- **Vulnerability Assessment:** Highlight potential security exposures based on scan results.
- **Scan History:** Store and review previous scans using SQLite.
- **Security Reports:** Review scan summaries and assessment findings.
- **PDF Export:** Print or save assessment reports as PDF.

## Screenshots

### CyberNex Dashboard

![CyberNex Dashboard](screenshots/dashboard.png)

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19, TypeScript |
| Styling | CSS |
| Build Tool | Vite |
| Backend | Python, FastAPI |
| API Server | Uvicorn |
| Database | SQLite |

## Project Architecture

```text
CyberNex/
├── backend/
│   └── app/
│       ├── analysis/
│       ├── api/
│       ├── database/
│       ├── reports/
│       ├── scanner/
│       └── main.py
├── frontend/
│   ├── public/
│   └── src/
│       ├── assets/
│       ├── App.tsx
│       ├── App.css
│       └── main.tsx
├── requirements.txt
└── README.md
```

## Installation and Setup

### Prerequisites

- Python 3.14 or compatible Python version
- Node.js and npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/2006anjali/CyberNex.git
cd CyberNex
```

### 2. Set up the backend

Create and activate a virtual environment:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

Install backend dependencies:

```powershell
pip install -r requirements.txt
```

Start the backend:

```powershell
python -m uvicorn backend.app.main:app --reload
```

Backend URL: http://127.0.0.1:8000

API documentation: http://127.0.0.1:8000/docs

### 3. Set up the frontend

Open another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Frontend URL: http://localhost:5173

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API status |
| GET | `/health` | Backend health check |
| POST | `/scan` | TCP port scanning |
| GET | `/history` | Retrieve scan history |
| GET | `/dashboard-stats` | Dashboard statistics |
| GET | `/vulnerabilities` | Potential exposure assessment |
| POST | `/service-detection` | Detect network services |

## Security and Limitations

- Network scanning is currently restricted to localhost.
- The scanner supports TCP port checks.
- Service identification depends on available network responses.
- Service versions are not guessed when they cannot be reliably identified.
- Vulnerability findings represent potential exposures, not confirmed exploitable vulnerabilities or verified CVEs.
- A filtered or non-responsive port does not prove that a firewall is present.

Only use network security tools on systems you own or have explicit permission to assess.

## Future Enhancements

- Authorized network target support with stronger access controls.
- Expanded service fingerprinting.
- CVE and vulnerability intelligence integration.
- Enhanced report generation.
- User authentication and role-based access control.
- Improved security monitoring and analytics.

## Author

**Anjali Prasad**

GitHub: [2006anjali](https://github.com/2006anjali)

## License

This project is available for educational and portfolio purposes.


