# OAuth2 Integration

The gateway includes an OAuth2 authorization-code integration surface:

- `GET /v1/auth/oauth/authorize`
- `GET /v1/auth/oauth/callback`

## Development Mode

By default, `MCP_FIREWALL_OAUTH_DEV_MODE=true`. In this mode the authorize endpoint returns a local callback URL that immediately issues a signed gateway JWT. This keeps the dashboard SSO flow testable without a real identity provider.

## Production Configuration

Set these environment variables for a real OAuth2 or OIDC provider:

```bash
MCP_FIREWALL_OAUTH_DEV_MODE=false
MCP_FIREWALL_OAUTH_CLIENT_ID=...
MCP_FIREWALL_OAUTH_CLIENT_SECRET=...
MCP_FIREWALL_OAUTH_AUTHORIZATION_URL=https://idp.example.com/oauth2/authorize
MCP_FIREWALL_OAUTH_TOKEN_URL=https://idp.example.com/oauth2/token
MCP_FIREWALL_OAUTH_USERINFO_URL=https://idp.example.com/oauth2/userinfo
MCP_FIREWALL_OAUTH_REDIRECT_URI=https://gateway.example.com/v1/auth/oauth/callback
```

The callback exchanges the provider code, fetches user info, then issues a gateway JWT with tenant-scoped RBAC claims.

## Dashboard

The SSO button calls `/v1/auth/oauth/authorize`. In development it completes the local callback directly. In production it redirects the browser to the identity provider.

## Security Notes

- Store client secrets in KMS or an external secret manager.
- Use HTTPS-only redirect URIs.
- Bind state to a durable session store before production use.
- Restrict allowed email domains per tenant.
- Map identity-provider groups to gateway RBAC roles.
