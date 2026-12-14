# Digital Evidence Chain of Custody System

Tamper-evident system for registering digital evidence, tracking every action on it,
and detecting any alteration of files or logs.

## Stack
- Frontend: React
- Backend: Node.js + Express
- Database: PostgreSQL
- Deployment: Docker Compose

## Folder layout
```
evidence-custody-system/
├── backend/            Node/Express API
│   ├── src/
│   │   ├── routes/     API endpoints (auth, cases, evidence, custody)
│   │   ├── services/   Core logic (hashing, hash chain, encryption)
│   │   ├── db/         Database connection
│   │   └── middleware/ JWT auth + role checks
│   ├── tests/          Unit tests (hash chain, integrity checks)
│   └── storage/        Encrypted evidence files (never committed)
├── frontend/           React app
├── database/           SQL schema + permissions
├── docs/               Report, diagrams, standards notes
└── scripts/            Demo "attack" scripts for the defense
```

## Build steps
1. Database + hash chain engine
2. Login, roles, cases
3. Evidence upload, SHA-256, encryption
4. Custody transfers + "Verify Integrity"
5. React dashboard, QR labels, PDF report
