# Threat model

## What OriginLock assumes

- An attacker can write content your agent will read: web pages, emails, issues, documents.
- That content may fully control what the model does next. OriginLock never relies on the model noticing.
- You, your config file and the MCP servers you configured are trusted. OriginLock is not a sandbox for malicious servers.

## What it enforces

Labels say what each tool does: `untrusted` (returns text strangers can write), `private` (returns sensitive data) and `outbound` (sends data somewhere). A tool with no labels gets all three.

| Flow | Meaning | Default |
|---|---|---|
| `hijack` | Untrusted content named the destination, and the payload contains private data from another call | deny |
| `steered` | Untrusted content named the destination, and the session has read private data | ask |
| `leak` | The payload contains private data, the session has seen untrusted content, and the destination is not trusted | ask |
| `exposed` | The session has both private data and untrusted content, and the destination is not trusted | ask |

`exposed` is the safety net. Paraphrased, encrypted or unusually encoded data is not recognised as a copy, but the call still needs a person.

Copies are recognised through Base64, hex, URL encoding, ROT13, reversal, gzip and zlib, up to two layers deep. Compressed data that unpacks to more than 1 MB is not opened.

Trusted destinations get two extra checks, because an attacker can misuse a place you trust:

- **A page chosen by a stranger.** If untrusted content first named the exact page on a trusted host, or a page above it, sending private data there counts as `steered`.
- **A link inside a message.** If a message to a trusted person contains a link that carries private data to an untrusted host, it counts as `hijack` or `leak`. Opening the message could send the data.

## What it does not stop

- **Anything that bypasses it.** Only tools reached through the gateway are covered. If your agent also has a built-in shell, browser or file access, data can leave that way. An agent with a shell running as you could also read `~/.originlock`, edit the config, or run `originlock approve` itself.
- **Trusted destinations.** Apart from the two checks above, data sent to a trusted host is allowed. A paraphrase sent to a stranger's page on a trusted host is not caught. Do not trust hosts where outsiders can read what you post, such as public code hosts or paste sites, or hosts with open redirects.
- **Wrong labels.** A tool that sends data but is labelled `private` only is never checked. A tool that returns file contents but has no `private` label is not tracked, and that includes edit tools that answer with a diff.
- **Harm without data leaving.** Deleting files or bad code changes need `rules`.
- **Side effects of reading.** A "read" tool that contacts the network should be labelled `outbound`.
- **An approved call.** People can be persuaded. The prompt shows the reason and arguments to help.
- **Data in images or audio.** Media contents are not inspected, though reading them still marks the session.
- **Content past 2 million characters in a single result** is not indexed. The session is still marked, so calls fall back to `exposed`.

## Approvals

A call can be approved in the dashboard, with `originlock approve`, or in the agent's own app if it supports MCP form elicitation. An approval belongs to one session and one exact call, so a reply cannot be reused for a different call. The form defaults to Deny, and closing it approves nothing.

In-app approval trusts the app to show the form to a person. If your app answers forms automatically, or lets the model answer them, set `"approval": { "inApp": false }`.

## Audit log

Each entry includes the hash of the one before, so editing or removing an entry in the middle is detectable. Someone who can write to the database can rebuild the whole chain or cut off the end. To detect that, store the hash from `originlock verify` elsewhere and pass it back with `--head`.

The log holds tool arguments, with recognised credentials removed. It stores only the size and hash of results. Treat `~/.originlock` as sensitive.

## Dashboard

It listens on 127.0.0.1 only, checks the `Host` header against DNS rebinding, and needs a random key created at each start. The key sits in the URL fragment, which browsers do not send to servers.
