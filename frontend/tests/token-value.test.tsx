import { i18n } from "@lingui/core"
import { describe, expect, test, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

vi.mock("../src/lib/api", () => ({ pb: { authStore: { isValid: false, record: null } } }))
i18n.loadAndActivate({ locale: "en", messages: {} })

const { TokenValue } = await import("../src/components/token-value")
const token = "dummy-agent-token-not-a-real-credential"

describe("token display privacy", () => {
	test("does not place the token in rendered text or attributes before reveal", () => {
		const html = renderToStaticMarkup(<TokenValue token={token} label="Token for test system" />)
		expect(html).not.toContain(token)
		expect(html).toContain("Token hidden")
		expect(html).toContain('aria-label="Reveal token"')
		expect(html).toContain('aria-label="Copy token"')
		expect(html).toContain('aria-pressed="false"')
	})

	test("disabled universal tokens remain masked and their controls cannot be used", () => {
		const html = renderToStaticMarkup(<TokenValue token={token} label="Universal token" disabled />)
		expect(html).not.toContain(token)
		expect(html.match(/disabled=""/g)).toHaveLength(2)
	})
})
