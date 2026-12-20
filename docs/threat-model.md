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

## What it does not stop

- **Anything that bypasses it.** Only tools reached through the gateway are covered. If your agent also has a built-in shell, browser or file access, data can leave that way. An agent with a shell running as you could also read `~/.originlock`, edit the config, or run `originlock approve` itself.
- **Trusted destinations.** Data sent to a trusted host is allowed. Do not trust hosts where outsiders can read what you post, such as public code hosts or paste sites, or hosts with open redirects.
- **Wrong labels.** A tool that sends data but is labelled `private` only is never checked. A tool that returns file contents but has no `private` label is not tracked, and that includes edit tools that answer with a diff.
- **Harm without data leaving.** Deleting files or bad code changes need `rules`.
- **Side effects of reading.** A "read" tool that contacts the network should be labelled `outbound`.
- **An approved call.** People can be persuaded. The prompt shows the reason and arguments to help.
- **Data in images or audio.** Media contents are not inspected, though reading them still marks the session.
- **Content past 2 million characters in a single result** is not indexed. The session is still marked, so calls fall back to `exposed`.

## Audit log

Each entry includes the hash of the one before, so editing or removing an entry in the middle is detectable. Someone who can write to the database can rebuild the whole chain or cut off the end. To detect that, store the hash from `originlock verify` elsewhere and pass it back with `--head`.

The log holds tool arguments, with recognised credentials removed. It stores only the size and hash of results. Treat `~/.originlock` as sensitive.

## Dashboard

It listens on 127.0.0.1 only, checks the `Host` header against DNS rebinding, and needs a random key created at each start. The key sits in the URL fragment, which browsers do not send to servers.
