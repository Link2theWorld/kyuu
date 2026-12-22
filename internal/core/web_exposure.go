package core

// Fact kinds emitted by the L0 public web bundle, runtime config, and error page checks.
const (
	// FactKindL0WebBundles records what one web origin serves to a browser: coverage, source maps, and API paths.
	FactKindL0WebBundles = "l0.web_bundles"
	// FactKindL0BundleKey records one key found in a page, bundle, or source map (name, location, fingerprint).
	FactKindL0BundleKey = "l0.bundle_key"
	// FactKindL0ConfigEndpoint records a public runtime config file holding a secret or an internal address.
	FactKindL0ConfigEndpoint = "l0.config_endpoint"
	// FactKindL0ErrorPage records an error response disclosing a debug page, stack trace, or absolute path.
	FactKindL0ErrorPage = "l0.error_page"
)
