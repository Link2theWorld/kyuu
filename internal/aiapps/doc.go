// Package aiapps holds minimal write clients for self-hosted AI applications,
// used by KYUU's direct containment (M2). Every change they make can be undone:
//
//   - Open WebUI: deactivate a function (is_active=false), or take a tool out of
//     service, and undo either change with RestoreItem.
//   - LiteLLM proxy: block and unblock a virtual key, addressed by the SHA-256
//     hash stored in LiteLLM_VerificationToken.token. Raw sk- keys are refused.
//
// # Endpoints
//
// Nothing else is called. IDs and hashes are checked against a whitelist and
// path-escaped before they are put into a URL.
//
// Open WebUI (admin API key, or admin session token, as Bearer):
//
//	GET    /api/v1/functions/id/{id}
//	POST   /api/v1/functions/id/{id}/toggle
//	GET    /api/v1/tools/id/{id}
//	GET    /api/v1/tools/id/{id}/valves             (backup before delete)
//	DELETE /api/v1/tools/id/{id}/delete             (tools without a switch)
//	POST   /api/v1/tools/create                     (restore, same id)
//	POST   /api/v1/tools/id/{id}/valves/update      (restore)
//	POST   /api/v1/tools/id/{id}/toggle             (only when the tool reports is_active)
//
// LiteLLM (master key as Bearer):
//
//	GET  /key/info?key={sha256}
//	POST /key/block   {"key": "{sha256}"}
//	POST /key/unblock {"key": "{sha256}"}
//
// # Tools on Open WebUI 0.5.x to 0.7.x
//
// Tools have no on/off switch before Open WebUI 0.13, so DisableItem takes a
// full backup (source, metadata, access control, admin valves) and deletes the
// tool; RestoreItem recreates it under the same id. Open WebUI 0.8 to 0.12
// keep tool access in a separate grants table that this client does not
// restore, so DisableItem refuses to delete there (ErrUnsupported) and changes
// nothing. If an instance is upgraded to 0.8 or later between DisableItem and
// RestoreItem, the tool is recreated without its access control and
// RestoreItem reports ErrUnsupported.
//
// # Safety
//
// HTTPS certificates are verified (optionally against a private CA only).
// Plain http is accepted only when the connection lands on a loopback or
// private address. Requests time out, response bodies are capped at
// MaxResponseBytes, environment proxies are not used, and redirects are
// followed only within the same origin and method. Errors never contain the
// API key or response bodies. Backup can contain tool source code and tool
// credentials: treat it as a secret.
package aiapps
