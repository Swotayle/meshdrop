# MeshDrop

### Local file sharing between your phone and computer

MeshDrop is a lightweight app for transferring files between devices on the same local network through a web browser. A FastAPI server running on the computer connects the PC dashboard and the phone interface over WebSocket.

## Screenshots

<p align="center">
  <img src="docs/screenshots/meshdrop-transfer-progress.png" width="350" alt="Incoming video transfer progress in MeshDrop" />
  <img src="docs/screenshots/meshdrop-connected.png" width="350" alt="Connected MeshDrop PC dashboard and device selection" />
</p>

The pairing QR code, six-digit code, and local IP have been blurred in these screenshots.

## Features

- Pair devices with a QR code or a time-limited six-digit code.
- Use a Noise XX handshake, a Short Authentication String (SAS), and TOFU key pinning during pairing.
- Require an explicit **Accept / Reject** decision for incoming transfers.
- Send files and folders in batches while preserving folder structure with relative paths.
- Use chunked transfers, SHA-256 integrity checks, an ACK window, and resume after a connection returns.
- Use separate interfaces for PC and mobile browsers, with automatic reconnection after disconnects.

## Quick start

### Windows

Start the server from the project directory:

```bat
.\start.bat
```

On the first run, the script creates a virtual environment, installs the packages listed in `requirements.txt`, and starts the server on port `8765`.

### Connect devices

1. On the computer, open `http://127.0.0.1:8765`.
2. Connect the phone to the same local network and open the PC address shown in the server console: `http://<PC-LAN-IP>:8765`.
3. Scan the QR code on the PC dashboard or enter the time-limited pairing code.
4. Select a target device and send a file or folder. The recipient can accept or reject the incoming transfer.

If Windows Firewall blocks the connection, check the network profile. You can optionally run the firewall rule script:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\firewall.ps1
```

## Project structure

| Path | Contents |
|---|---|
| `server/` | FastAPI app, WebSocket hub, pairing, and transfer helpers |
| `web/` | PC dashboard, phone interface, and browser transfer code |
| `protocol/` | Protocol test vectors |
| `tests/` | Protocol, transfer, and server tests |
| `docs/` | Technical details, plan, and threat model |

## Tests

```powershell
.\venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider --ignore=tests\ws_reset_test.py
```

## Security note

Treat pairing QR codes and pairing codes like access credentials. Do not share active codes or QR images publicly. Compare the security code shown on both devices during pairing. See the [threat model](docs/THREAT_MODEL.md) and [protocol overview](docs/SPEC.md) for details.
