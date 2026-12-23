package params

// Wordlist returns the built-in parameter name list (500+ entries).
func Wordlist() []string {
	if len(builtinWordlist) > 0 {
		out := make([]string, len(builtinWordlist))
		copy(out, builtinWordlist)
		return out
	}
	return generateWordlist()
}

var builtinWordlist []string

func init() {
	builtinWordlist = generateWordlist()
}

func generateWordlist() []string {
	base := []string{
		// Tier 1: Highest-yield bug bounty & security control parameters (top 120)
		"id", "q", "query", "search", "s", "url", "uri", "next", "redirect", "redirect_uri",
		"return", "return_to", "return_path", "callback", "callback_url", "dest", "destination", "target", "target_url", "rurl",
		"file", "filename", "filepath", "file_path", "path", "template", "template_path", "view", "view_path", "include_path",
		"admin", "is_admin", "role", "roles", "debug", "dev", "dev_mode", "test", "bypass", "override",
		"impersonate", "as_user", "sudo", "skip_auth", "internal", "cmd", "command", "exec", "execute", "eval",
		"shell", "__proto__", "constructor", "_method", "order", "order_by", "sort", "sort_by", "sort_order", "dir",
		"filter", "where", "fields", "select", "page", "p", "limit", "offset", "per_page", "size", "lang", "locale", "language",
		"user", "user_id", "userid", "username", "email", "password", "token", "access_token", "api_key", "apikey",
		"key", "secret", "auth", "code", "state", "scope", "client_id", "action", "do", "op",
		"mode", "type", "format", "output", "data", "payload", "body", "content", "proxy", "proxy_url",
		"fetch", "fetch_url", "remote", "remote_url", "load_url", "webhook", "bucket", "s3_bucket", "role_arn", "metadata_url",
		"amount", "price", "total", "qty", "quantity", "discount", "coupon", "refund", "voucher", "transfer_amount",
		// Tier 2: Core identity, session, tenancy, commerce, API & infra parameters
		"uid", "pass", "pwd", "refresh_token", "session", "sessionid", "sid", "csrf", "csrf_token", "xsrf",
		"nonce", "term", "keyword", "start", "count", "category", "cat", "operation",
		"country", "region", "currency", "product", "product_id", "item", "item_id", "order_id", "invoice",
		"invoice_id", "customer", "customer_id", "account", "account_id", "group", "group_id", "team", "team_id", "org",
		"org_id", "tenant", "tenant_id", "domain", "host", "hostname", "port", "protocol", "scheme", "method",
		"version", "v", "api", "endpoint", "resource", "ref", "reference", "parent", "parent_id", "child",
		"child_id", "from", "to", "date", "start_date", "end_date", "since", "until", "created", "updated",
		"modified", "deleted", "status", "active", "enabled", "disabled", "visible", "hidden", "public", "private",
		"scopes", "permission", "permissions", "grant_type", "client_secret", "response_type", "approval_prompt",
		"subscription", "plan", "promo", "promocode", "gift", "card", "number", "cvv", "exp", "zip",
		"postal", "address", "street", "city", "phone", "mobile", "message", "msg", "text", "json",
		"xml", "html", "theme", "skin", "color", "width", "height", "x", "y", "z",
		"lat", "lon", "latitude", "longitude", "geo", "location", "tag", "tags", "label", "labels",
		"comment", "comments", "note", "notes", "title", "description", "desc", "summary", "details", "preview",
		"draft", "publish", "save", "submit", "confirm", "verify", "validate", "check", "upload", "download",
		"import", "export", "sync", "async", "notify", "notification", "alert", "subscribe", "unsubscribe", "follow",
		"share", "like", "vote", "rating", "score", "rank", "level", "stage", "step", "phase",
		"tab", "section", "module", "component", "widget", "plugin", "extension", "addon", "channel", "source",
		"medium", "campaign", "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "gclid", "fbclid", "msclkid",
		"ref_id", "affiliate", "partner", "vendor", "supplier", "manufacturer", "brand", "model", "serial", "sku",
		"barcode", "isbn", "ean", "upc", "hash", "signature", "sig", "checksum", "crc", "etag",
		"cache", "nocache", "reload", "force", "reset", "clear", "flush", "purge", "refresh", "rev",
		"revision", "build", "commit", "branch", "repo", "repository", "project", "workspace", "folder", "directory",
		"object", "blob", "asset", "media", "image", "img", "avatar", "icon", "logo", "banner",
		"thumbnail", "video", "audio", "stream", "channel_id", "playlist", "track", "album", "artist", "genre",
		"year", "month", "day", "hour", "minute", "second", "timezone", "tz", "timestamp", "ts",
		"epoch", "ttl", "expires", "expiry", "duration", "interval", "frequency", "repeat", "loop", "cycle",
		"batch", "chunk", "part", "segment", "fragment", "packet", "frame", "block", "slot", "index",
		"position", "cursor", "marker", "pointer", "handle", "ticket", "request_id", "trace_id", "span_id", "correlation_id",
		"transaction_id", "payment_id", "charge_id", "intent_id", "setup_intent", "customer_email", "billing", "shipping", "tax", "vat",
		"fee", "tip", "balance", "credit", "debit", "wallet", "iban", "swift", "bic", "routing",
		"sort_code", "ssn", "tax_id", "vat_id", "company", "company_id", "employer", "employee", "staff", "member",
		"membership", "invite", "invitation", "referral", "referrer", "affiliate_id", "agent", "broker", "dealer", "distributor",
		"reseller", "merchant", "store", "shop", "market", "listing", "offer", "bid", "ask", "quote",
		"estimate", "forecast", "goal", "objective", "milestone", "deadline", "priority", "severity", "impact", "risk",
		"threat", "vulnerability", "issue", "bug", "defect", "incident", "case", "ticket_id", "support", "help",
		"faq", "kb", "article", "post", "post_id", "blog", "story", "feed", "timeline", "event",
		"event_id", "calendar", "schedule", "appointment", "booking", "reservation", "slot_id", "room", "room_id", "seat",
		"seat_id", "table", "table_id", "guest", "guests", "adult", "child_count", "infant", "pet", "vehicle",
		"plate", "vin", "make", "site", "feed_url", "host_url", "relay", "mirror", "service_url", "forward",
		"forward_to", "open", "view_url", "ref_url", "back_url", "endpoint_url", "source_url", "href", "link", "is_staff",
		"is_superuser", "superuser", "privilege", "privileges", "su", "switch_user", "ghost", "developer", "test_mode", "debug_mode",
		"root", "god", "god_mode", "master", "operator", "privileged", "elevated", "whitelist", "no_auth", "disable_auth",
		"s3_key", "aws_key", "aws_secret", "aws_token", "session_token", "cluster", "namespace", "pod", "sub_account", "project_id",
		"resource_id", "instance_id", "zone", "provider", "secret_key", "private_key", "public_key", "bearer", "oauth_token", "auth_token",
		"id_token", "jwt", "layout_file", "render_file", "pdf_url", "report_file", "export_file", "attachment", "doc", "source_file",
		"conf", "ini", "env", "dot_env", "config_file", "log_file", "base_dir", "root_dir", "cli", "expression",
		"spel", "script", "bin", "process", "daemon", "prototype", "_json", "authenticity_token", "direction", "group_by",
		"having", "column", "field", "schema", "db", "database", "sql", "clause", "subtotal", "cost",
		"cart_id", "checkout_id", "recipient", "operationName", "variables", "pretty", "raw", "verbose",
	}

	seen := map[string]struct{}{}
	var out []string
	add := func(name string) {
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	for _, n := range base {
		add(n)
	}
	prefixes := []string{"user", "account", "item", "order", "product", "api", "meta", "custom", "input", "param"}
	suffixes := []string{"id", "name", "key", "token", "code", "value", "data", "type", "status", "flag"}
	for _, p := range prefixes {
		for _, s := range suffixes {
			add(p + "_" + s)
			add(p + s)
		}
	}
	return out
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	pos := len(b)
	n := i
	for n > 0 {
		pos--
		b[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(b[pos:])
}

func WordlistSize() int {
	return len(builtinWordlist)
}
