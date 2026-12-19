# Rules

Every finding links here. Each rule says what it looks for, why it matters and how to fix
it. To silence a finding you have checked, add `vibecheck-scan: ignore <id> <reason>` on
that line or the line above.

## VC001

**Secret key written into the code** · default severity: critical

Anyone who can see this code can copy the key and use it. In browser code that is every visitor; in a repository it is everyone with access, and leaked keys are found by bots within minutes of being pushed. They can run up your bill or reach your data.

**How to fix:** Revoke this key in the provider's dashboard now and create a new one. Put the new key in an environment variable on the server only, and call the API from a server route.

```text
Risky:  const openai = new OpenAI({ apiKey: "sk-proj-…" });
Safer:  const openai = new OpenAI(); // key read on the server from OPENAI_API_KEY
```

## VC002

**Secret exposed through a public environment variable** · default severity: critical

Variables starting with NEXT_PUBLIC_, VITE_, REACT_APP_ or EXPO_PUBLIC_ are copied into the JavaScript sent to every visitor. Putting a secret in one publishes it, even though it lives in an .env file.

**How to fix:** Rename the variable without the public prefix so it stays on the server, use it only in server code, and rotate the key because it may already have been exposed.

```text
Risky:  NEXT_PUBLIC_OPENAI_API_KEY=…
Safer:  OPENAI_API_KEY=…   # no public prefix, used only in server code
```

## VC003

**Paid API called straight from the browser** · default severity: high

To call these APIs the browser needs your secret key, so every visitor can read it in their developer tools and use your account. Anyone can also call the API as often as they like, at your cost.

**How to fix:** Move the call into a server route (for example an API route or server action) that keeps the key in a server-only environment variable. Have the browser call that route, and add a login check and rate limit there.

```text
Risky:  import OpenAI from "openai"; // in a React component
Safer:  await fetch("/api/chat", { method: "POST", body })
```

## VC004

**.env file can end up in Git** · default severity: high

An .env file holds your passwords and API keys. Once it is committed it stays in the repository's history, even if you delete it later, and anyone with access to the repository (or everyone, if it is public) can read it.

**How to fix:** Add .env* (and !.env.example) to .gitignore. If it was already committed, run git rm --cached on it, and rotate every key it contained.

```text
Risky:  .env committed, or missing from .gitignore
Safer:  .gitignore contains `.env*` and `!.env.example`
```

## VC005

**Database open to everyone** · default severity: critical

Firebase and Supabase let the browser talk to the database directly. These rules are the only thing deciding who can read or change data, and here they let anyone, without logging in, read, change or delete everything.

**How to fix:** Firebase: allow access only when request.auth != null, and only to the user's own documents. Supabase: enable row level security on every table and add policies that check auth.uid().

```text
Risky:  allow read, write: if true;
Safer:  allow read, write: if request.auth.uid == userId;
```

## VC006

**SQL query built from strings** · default severity: high

When values are pasted into the SQL text, someone can send a value that changes the query itself (SQL injection) and read, change or delete data they should never reach.

**How to fix:** Pass values as query parameters, never by joining or formatting text: placeholders like %s, ? or $1 with a separate list of values, or your ORM's query builder.

```text
Risky:  cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
Safer:  cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
```

## VC007

**CORS open to every website** · default severity: high

CORS decides which websites may call your API from a browser. Allowing every origin is fine for a fully public, read-only API, but together with cookies or logins it lets any website make requests as your signed-in users.

**How to fix:** List the exact origins that need access (for example https://yourapp.com) instead of * or 'reflect any origin', especially when credentials are allowed.

```text
Risky:  app.use(cors({ origin: true, credentials: true }))
Safer:  app.use(cors({ origin: ["https://yourapp.com"], credentials: true }))
```

## VC008

**Debug mode left on** · default severity: medium

Debug mode shows detailed error pages with your code, settings and sometimes secrets to anyone who triggers an error. Some debuggers even let visitors run code on the server.

**How to fix:** Turn debug mode on only through an environment variable that is off in production, for example DEBUG = os.environ.get('DEBUG') == '1'.

```text
Risky:  DEBUG = True
Safer:  DEBUG = os.environ.get("DEBUG") == "1"
```

## VC009

**Weak or default secret** · default severity: high

Login tokens and sessions are only as safe as the secret that signs them. A short, common or default secret can be guessed, and then anyone can create a valid login as any user. A fallback value means production silently uses it if the variable is missing.

**How to fix:** Generate a long random secret (for example: python -c "import secrets; print(secrets.token_urlsafe(48))"), keep it in an environment variable, and make the app refuse to start if it is missing. Always verify token signatures.

```text
Risky:  jwt.sign(payload, "secret")
Safer:  jwt.sign(payload, process.env.JWT_SECRET) // long random value, no fallback
```

## VC010

**Unsafe HTML or code built from data** · default severity: medium

If any part of this value comes from a user, a URL or the database, an attacker can inject their own script or code. In the browser that can steal sessions or act as the user; on the server it can run commands.

**How to fix:** Render text as text (textContent, or normal JSX {value}) instead of HTML. If you really need HTML, clean it with a sanitizer such as DOMPurify first. Never pass data to eval, exec or new Function.

```text
Risky:  <div dangerouslySetInnerHTML={{ __html: comment }} />
Safer:  <div>{comment}</div>
```

## VC011

**AI endpoint without limits** · default severity: medium

Every call to an AI model costs money. A route that anyone can call, with no login, rate limit or cap on the answer length, lets a bot or a curious visitor run up a large bill overnight. This is a best guess from the code: check whether limits live elsewhere.

**How to fix:** Require a signed-in user (or a verified email) before calling the model, add a rate limit per user and per IP, cap the output length, and set a spending limit with the AI provider.

```text
Risky:  export async function POST(req) { … openai.chat.completions.create(…) }
Safer:  check the session, rate-limit, and set max_tokens before calling the model
```
