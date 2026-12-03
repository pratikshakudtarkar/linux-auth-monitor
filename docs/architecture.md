# Architecture

```mermaid
flowchart TD
    A[OpenSSH authentication log] --> B[Live file tailer]
    B --> C[SSH event parser]
    C --> D{SUCCESS or FAILED?}
    D -->|FAILED| E[Brute-force detector]
    D -->|FAILED| F[Password-spraying detector]
    D -->|FAILED| G[Failure history by username and IP]
    D -->|SUCCESS| H[New source-IP detector]
    D -->|SUCCESS| I[Odd-hour detector]
    D -->|SUCCESS| J[Success-after-failures detector]
    E --> K[Terminal and alert log]
    F --> K
    H --> K
    I --> K
    J --> K
    B --> L[Checkpoint]
    E --> M[Persistent detection state]
    F --> M
    H --> M
    G --> M
```

The parser normalizes supported OpenSSH password-authentication lines into timestamp, username, source IP, source port, and status fields. Detection rules consume those normalized events. State and checkpoint files allow the monitor to continue across normal restarts.
