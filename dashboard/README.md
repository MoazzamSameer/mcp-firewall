# MCP Firewall Dashboard

Next.js 15 dashboard for the AI Agent Security Gateway.

## Run

```bash
npm install
npm run dev
```

The dashboard runs on port `3001`.

## Connect To The API

Copy `.env.example` to `.env.local` if you need to change defaults:

```bash
NEXT_PUBLIC_MCP_FIREWALL_API_URL=http://127.0.0.1:8080
NEXT_PUBLIC_MCP_FIREWALL_API_KEY=mcpf_dev_local
```

The dashboard reads `/health` and sends live `/v1/evaluate` requests from the API console.

## Auth UI

The dashboard includes a frontend login gate with:

- Tenant slug
- Work email
- Password mode
- SSO/SAML mode
- Local console lock action

The password flow calls `/v1/auth/login`, stores the returned JWT in component state, and sends subsequent evaluation requests with `Authorization: Bearer`.

The default development password is:

```text
mcpf-dev-password
```

Replace the demo verifier with OAuth2 or SAML before using it for real access control.

## Build

```bash
npm run build
```

## Notes

- Ported from the static prototype in `frontend/`.
- Uses TypeScript, Next.js App Router, React 19, and Framer Motion.
- Styling is currently plain CSS so the design can run without shadcn/ui generation.
