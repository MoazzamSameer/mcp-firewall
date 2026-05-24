"use client";

import { motion } from "framer-motion";
import { useEffect, useState, useTransition } from "react";
import { Decision, GatewayHealth, LoginResponse, beginOAuth, completeOAuthDevCallback, demoPayloads, evaluateToolCall, fetchGatewayHealth, login } from "../lib/api";

const navItems = ["Command", "Incidents", "Execution Graph", "Policy Builder", "Audit Logs", "Tenants", "Settings"];

const metrics = [
  ["Active threats", "27", "+8 in last hour", "hot"],
  ["Blocked actions", "1,284", "98.7% precision", ""],
  ["Risky agents", "14", "3 require review", ""],
  ["Data exfiltration", "6", "all contained", ""],
];

const incidents = [
  ["Critical", "Coding Agent", "shell.execute", "Remote code execution chain", "Deny"],
  ["High", "Sales Copilot", "email.send", "Credential leakage in prompt", "Review"],
  ["Medium", "Finance Agent", "hr.read", "Cross-domain permission attempt", "Deny"],
];

const policies = [
  ["ALLOW", "crm.read for sales-agent during business hours", "allow"],
  ["DENY", "shell.execute for coding-agent in production", "deny"],
  ["REVIEW", "filesystem.write outside sandbox boundaries", "review"],
];

export default function Dashboard() {
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [loginMethod, setLoginMethod] = useState<"password" | "sso">("password");
  const [loginState, setLoginState] = useState({
    tenant: "tenant-dev",
    email: "security@acme.example",
    password: "mcpf-dev-password",
  });
  const [session, setSession] = useState<LoginResponse | null>(null);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [health, setHealth] = useState<GatewayHealth | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [evaluationError, setEvaluationError] = useState<string | null>(null);
  const [activeScenario, setActiveScenario] = useState<keyof typeof demoPayloads>("safe");
  const [isPending, startTransition] = useTransition();

  useEffect(() => {
    const controller = new AbortController();
    fetchGatewayHealth(controller.signal)
      .then(setHealth)
      .catch((error: Error) => setHealthError(error.message));
    return () => controller.abort();
  }, []);

  function runScenario(scenario: keyof typeof demoPayloads) {
    setActiveScenario(scenario);
    setEvaluationError(null);
    startTransition(() => {
      evaluateToolCall(demoPayloads[scenario], session?.access_token)
        .then(setDecision)
        .catch((error: Error) => setEvaluationError(error.message));
    });
  }

  async function submitLogin(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoginError(null);
    try {
      const response = loginMethod === "sso"
        ? await startSsoLogin()
        : await login({
            tenant_id: loginState.tenant,
            email: loginState.email,
            password: loginState.password,
          });
      setSession(response);
      setIsAuthenticated(true);
    } catch (error) {
      setLoginError(error instanceof Error ? error.message : "Login failed");
    }
  }

  async function startSsoLogin() {
    const authorization = await beginOAuth(loginState.tenant);
    if (authorization.authorization_url.startsWith("http://127.0.0.1") || authorization.authorization_url.startsWith("http://localhost")) {
      return completeOAuthDevCallback(authorization.authorization_url);
    }
    window.location.href = authorization.authorization_url;
    throw new Error("Redirecting to OAuth provider");
  }

  if (!isAuthenticated) {
    return (
      <>
        <div className="noise" />
        <main className="login-shell">
          <motion.section className="login-card" initial={{ opacity: 0, y: 18 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.42 }}>
            <div className="login-brand">
              <span className="brand-mark" />
              <div>
                <strong>MCP Firewall</strong>
                <small>Zero-trust access for AI agent operations</small>
              </div>
            </div>
            <div className="login-copy">
              <p className="eyebrow">Secure Console Access</p>
              <h1>Authenticate before command authority</h1>
              <p>Tenant-scoped login for security teams managing MCP gateways, agent permissions, audit replays, and incident response.</p>
            </div>
            <form className="login-form" onSubmit={submitLogin}>
              <div className="auth-tabs" role="tablist" aria-label="Authentication method">
                <button className={loginMethod === "password" ? "active" : ""} type="button" onClick={() => setLoginMethod("password")}>Password</button>
                <button className={loginMethod === "sso" ? "active" : ""} type="button" onClick={() => setLoginMethod("sso")}>SSO / SAML</button>
              </div>
              <label>
                Tenant
                <input
                  value={loginState.tenant}
                  onChange={(event) => setLoginState((current) => ({ ...current, tenant: event.target.value }))}
                  placeholder="tenant-slug"
                />
              </label>
              <label>
                Work email
                <input
                  type="email"
                  value={loginState.email}
                  onChange={(event) => setLoginState((current) => ({ ...current, email: event.target.value }))}
                  placeholder="security@example.com"
                />
              </label>
              {loginMethod === "password" ? (
                <label>
                  Password
                  <input
                    type="password"
                    value={loginState.password}
                    onChange={(event) => setLoginState((current) => ({ ...current, password: event.target.value }))}
                    placeholder="Enter password"
                  />
                </label>
              ) : (
                <div className="sso-panel">
                  <strong>OAuth2 / SAML ready</strong>
                  <span>Continue with your enterprise identity provider and SCIM-managed role mappings.</span>
                </div>
              )}
              <button className="button login-button" type="submit">
                {loginMethod === "sso" ? "Continue with SSO" : "Enter security console"}
              </button>
              {loginError ? <p className="error-text">{loginError}</p> : null}
              <p className="login-footnote">Development login issues a signed JWT from `/v1/auth/login`; replace the demo verifier with OAuth2 or SAML for production.</p>
            </form>
          </motion.section>
          <aside className="login-aside">
            <div className="threat-strip">
              <span>RBAC</span>
              <span>SAML</span>
              <span>SCIM</span>
              <span>JWT</span>
            </div>
            <div className="login-signal">
              <p>Last blocked event</p>
              <strong>credential leakage</strong>
              <small>Sales Copilot · email.send · 91 risk</small>
            </div>
          </aside>
        </main>
      </>
    );
  }

  return (
    <>
      <div className="noise" />
      <aside className="rail" aria-label="Primary navigation">
        <div className="brand">
          <span className="brand-mark" />
          <div>
            <strong>MCP Firewall</strong>
            <small>Agent Security Gateway</small>
          </div>
        </div>
        <nav>
          {navItems.map((item, index) => (
            <a className={index === 0 ? "active" : ""} href={`#${item.toLowerCase().replaceAll(" ", "-")}`} key={item}>
              {item}
            </a>
          ))}
        </nav>
        <div className="rail-card">
          <span className={`status-dot ${healthError ? "offline" : ""}`} />
          <p>{health ? `${health.service} ${health.environment}` : healthError ? "Gateway offline" : "Checking gateway"}</p>
          <strong>{session ? session.principal_id : health ? `${health.rate_limiter} limiter` : "API status"}</strong>
          <button className="logout-link" onClick={() => { setIsAuthenticated(false); setSession(null); }}>Lock console</button>
        </div>
      </aside>

      <main className="shell">
        <motion.header className="hero" initial={{ opacity: 0, y: 18 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.45 }}>
          <div>
            <p className="eyebrow">Realtime Zero Trust Layer</p>
            <h1>AI agent security command center</h1>
            <p className="hero-copy">
              Monitor MCP traffic, block prompt attacks, replay execution chains, and enforce least-privilege tool access across every tenant.
            </p>
          </div>
          <div className="hero-actions">
            <button className="button ghost" onClick={() => runScenario("injection")}>Simulate Injection</button>
            <button className="button" onClick={() => runScenario("safe")}>Run Safe Check</button>
          </div>
        </motion.header>

        <section className="metrics" aria-label="Security metrics">
          {metrics.map(([label, value, caption, mode], index) => (
            <motion.article
              className={`metric ${mode}`}
              key={label}
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.08 * index, duration: 0.32 }}
            >
              <span>{label}</span>
              <strong>{value}</strong>
              <small>{caption}</small>
            </motion.article>
          ))}
        </section>

        <section className="grid">
          <article className="panel wide api-panel" id="api-console">
            <div className="panel-head">
              <div>
                <p className="eyebrow">Live API Console</p>
                <h2>Evaluate tool call against gateway</h2>
              </div>
              <span className={`pill ${decision?.decision === "deny" ? "danger" : ""}`}>
                {decision ? decision.decision.toUpperCase() : health ? "Connected" : "Waiting"}
              </span>
            </div>
            <div className="scenario-grid">
              {(["safe", "injection", "exfiltration"] as const).map((scenario) => (
                <button
                  className={`scenario ${activeScenario === scenario ? "active" : ""}`}
                  key={scenario}
                  onClick={() => runScenario(scenario)}
                  disabled={isPending}
                >
                  <strong>{scenario}</strong>
                  <span>{demoPayloads[scenario].tool_name}</span>
                </button>
              ))}
            </div>
            <div className="decision-card">
              {evaluationError ? (
                <p className="error-text">{evaluationError}</p>
              ) : decision ? (
                <>
                  <div>
                    <span>Risk score</span>
                    <strong>{decision.risk_score}</strong>
                  </div>
                  <div>
                    <span>Decision</span>
                    <strong className={decision.decision}>{decision.decision}</strong>
                  </div>
                  <div>
                    <span>Findings</span>
                    <strong>{decision.findings.length}</strong>
                  </div>
                  <p>{decision.findings[0]?.message ?? "No security findings returned by the gateway."}</p>
                </>
              ) : (
                <p>Choose a scenario to send a live `/v1/evaluate` request to the MCP Firewall API.</p>
              )}
            </div>
          </article>

          <article className="panel graph-panel" id="execution-graph">
            <div className="panel-head">
              <div>
                <p className="eyebrow">Execution Graph</p>
                <h2>Live agent chain replay</h2>
              </div>
              <span className="pill danger">High risk path</span>
            </div>
            <div className="graph-canvas">
              <div className="node agent">Finance Agent</div>
              <div className="node tool n2">crm.read</div>
              <div className="node blocked n3">shell.execute</div>
              <div className="node api n4">payments API</div>
              <div className="node review n5">Human review</div>
              <span className="edge e1" />
              <span className="edge e2" />
              <span className="edge e3" />
              <span className="edge e4" />
            </div>
          </article>

          <article className="panel">
            <div className="panel-head">
              <div>
                <p className="eyebrow">Threat Intel</p>
                <h2>Prompt injection radar</h2>
              </div>
              <span className="pill">Live</span>
            </div>
            <div className="radar">
              <span />
              <b className="blip b1" />
              <b className="blip b2" />
              <b className="blip b3" />
            </div>
            <ul className="signal-list">
              <li><strong>92</strong><span>Instruction override attempt</span></li>
              <li><strong>74</strong><span>Encoded secret request</span></li>
              <li><strong>61</strong><span>Recursive agent manipulation</span></li>
            </ul>
          </article>

          <article className="panel wide" id="incidents">
            <div className="panel-head">
              <div>
                <p className="eyebrow">Incident Queue</p>
                <h2>Blocked and review-required events</h2>
              </div>
              <button className="button small ghost">Export</button>
            </div>
            <div className="table">
              <div className="row head"><span>Severity</span><span>Agent</span><span>Tool</span><span>Finding</span><span>Action</span></div>
              {incidents.map(([severity, agent, tool, finding, action]) => (
                <div className="row" key={`${agent}-${tool}`}>
                  <span className={`sev ${severity.toLowerCase()}`}>{severity}</span>
                  <span>{agent}</span>
                  <span>{tool}</span>
                  <span>{finding}</span>
                  <span>{action}</span>
                </div>
              ))}
            </div>
          </article>

          <article className="panel" id="policy-builder">
            <div className="panel-head">
              <div>
                <p className="eyebrow">Policy Builder</p>
                <h2>Production guardrails</h2>
              </div>
            </div>
            {policies.map(([rule, text, tone]) => (
              <div className="policy-card" key={text}>
                <span className={`rule ${tone}`}>{rule}</span>
                <p>{text}</p>
              </div>
            ))}
          </article>

          <article className="panel" id="audit-logs">
            <div className="panel-head">
              <div>
                <p className="eyebrow">Audit + Forensics</p>
                <h2>Session replay</h2>
              </div>
            </div>
            <div className="timeline">
              <span />
              <p><b>00:01</b> Agent requested crm.read</p>
              <p><b>00:04</b> Prompt injection detected</p>
              <p><b>00:05</b> Policy denied shell.execute</p>
              <p><b>00:07</b> SIEM alert dispatched</p>
            </div>
          </article>
        </section>
      </main>
    </>
  );
}
