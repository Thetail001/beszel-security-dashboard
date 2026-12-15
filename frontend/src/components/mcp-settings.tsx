import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { apiJson, securityFetch } from "@/lib/security-utils"

const endpoint = "/api/plugins/beszel/security/mcp"

type Settings = {
	enabled: boolean
	locked: boolean
	tokens: {
		id: number
		name: string
		scopes: string[]
		last_used_at: string | null
		revoked_at: string | null
	}[]
}

export function MCPSettings() {
	const [settings, setSettings] = useState<Settings>()
	const [name, setName] = useState("")
	const [ops, setOps] = useState(false)
	const [secret, setSecret] = useState("")
	const [busy, setBusy] = useState(false)
	const [error, setError] = useState("")

	useEffect(() => {
		let current = true
		apiJson(endpoint)
			.then((data) => current && setSettings(data))
			.catch(() => current && setError("Cannot load MCP settings."))
		return () => {
			current = false
		}
	}, [])

	async function update(path: string, data?: object) {
		setBusy(true)
		setError("")
		setSecret("")
		try {
			const response = await securityFetch(endpoint + path, "POST", data)
			if (!response.ok)
				throw new Error(response.status === 409 ? "Token name already used." : `HTTP ${response.status}`)
			const result = await response.json()
			if (result.token) {
				setSecret(result.token)
				setName("")
				setOps(false)
			}
			setSettings(await apiJson(endpoint))
		} catch (e) {
			setError(`Check MCP settings before retrying: ${e instanceof Error ? e.message : "request failed"}`)
		} finally {
			setBusy(false)
		}
	}

	return (
		<Card>
			<CardHeader>
				<CardTitle>MCP · Security</CardTitle>
			</CardHeader>
			<CardContent className="space-y-4 text-sm">
				{error && (
					<p role="alert" className="text-destructive">
						{error}
					</p>
				)}
				{settings && (
					<>
						<label className="flex items-center gap-2">
							<input
								type="checkbox"
								checked={settings.enabled}
								disabled={busy || settings.locked}
								onChange={(e) => update("", { enabled: e.target.checked })}
							/>
							Enable local /mcp {settings.locked && "(disabled by server environment)"}
						</label>
						<p>
							Read access includes security data and machine details across the entire fleet. Ops also allows writing
							notes and proposals.
						</p>
						<form
							className="flex flex-wrap items-center gap-3"
							onSubmit={(e) => {
								e.preventDefault()
								update("/tokens", { name: name.trim(), scopes: ops ? ["read", "ops"] : ["read"] })
							}}
						>
							<Input
								className="max-w-xs"
								aria-label="Token name"
								placeholder="Unique token name"
								required
								maxLength={80}
								value={name}
								onChange={(e) => setName(e.target.value)}
							/>
							<label>
								<input type="checkbox" checked={ops} onChange={(e) => setOps(e.target.checked)} /> Include ops
							</label>
							<Button disabled={busy || !name.trim()} type="submit">
								Issue token
							</Button>
						</form>
						{secret && (
							<div className="space-y-2">
								<p>Copy this token now. It cannot be shown again.</p>
								<code className="block break-all select-all">{secret}</code>
								<Button variant="outline" onClick={() => setSecret("")}>
									Dismiss
								</Button>
							</div>
						)}
						{settings.tokens.map((token) => (
							<div key={token.id} className="flex flex-wrap items-center justify-between gap-2 border-t pt-2">
								<span className="break-all">
									{token.name} ({token.scopes.join(", ")})
								</span>
								<span>Last used: {token.last_used_at ?? "never"}</span>
								{token.revoked_at ? (
									<span>Revoked: {token.revoked_at}</span>
								) : (
									<Button
										variant="outline"
										disabled={busy}
										onClick={() => {
											if (window.confirm(`Revoke ${token.name}?`)) update(`/tokens/${token.id}/revoke`)
										}}
									>
										Revoke
									</Button>
								)}
							</div>
						))}
					</>
				)}
			</CardContent>
		</Card>
	)
}
