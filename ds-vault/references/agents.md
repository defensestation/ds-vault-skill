# AI agents: use a login without seeing it

The agent says which web request it wants. The host adds the login, sends the request, and gives back the answer without the login in it. For risky requests, a person sees the exact request first and says yes or no. Read `format/features/web-requests.md` and `format/protocols/approvals.md` first. Build the host and the service's side from [services.md](services.md).

| Part | Where it runs | Example | Test |
|---|---|---|---|
| **Host** | A computer that the owner controls | [service_host.mjs](../examples/service_host.mjs) | `scripts/test-service.mjs` |
| **MCP server** | Beside the agent. Holds a connection key, no root, no password. | [mcp_server.mjs](../examples/mcp_server.mjs) | `scripts/test-mcp.mjs` |
| **The person's app** | The person's own device | None | `scripts/test-features.mjs --group questions` |
| **The rules** | The person's own app | None | `scripts/test-save.mjs` |

**An agent with a shell on the same account can read what that account can read.** Run the host under another account or on another machine. The connection key only lets the agent do what the rules allow, but keep it out of the agent's reach too.

## 1. The rules, set by the owner

The changes `web-rule` and `permit` are in [features.md](features.md#more-kinds-of-change-in-save). In the app's screen:

- Start with reading requests only, for one address and the narrowest path.
- Requests that change, send, buy or delete something should need a yes each time. Make that the choice your screen starts with for everything but `GET` and `HEAD`.
- Make a login at the website for the agent alone, with the fewest rights that work. The host limits the requests, not what the website does with them.
- Never allow a request that shows, makes or changes a password or key at the website. Its answer would hold a secret that the host doesn't know, so the host can't take it out.
- Say in plain words what the rule allows, before saving it.

## 2. The host

- `judge` checks the address, method, path and headers. It works on the exact text, with no repair.
- `sendCall` connects to that address only, checks the certificate, and never follows a redirect or tries again. Don't swap in a library that does either by default.
- `cleanAnswer` takes the login out of the answer **before** shortening it.
- When a request went out and no full answer came back, say `unclear`. It may have worked. An approval that was spent stays spent.
- Open questions are limited for each program. `sameQuestion` gives the same ID for the same request.

The tester runs a made-up https website on this computer. The `start` line then also has `web`: `address`, `port`, and `ca`, the certificate to trust. Send every request there, but check the certificate for the real name in the request. **Only the adapter knows `web`.** The product has no such setting.

## 3. The person's app

| Request | Given | Answer |
|---|---|---|
| `questions` | State | `questions`: each with `ask`, `app`, `item`, `action`, `why`, `ends` in minutes. For a web request also `method`, `url`, `headers` and `body` (base64). For a signature `message`. |
| `answer` | State, `ask`, `yes`: `true` or `false` | The save |

- Show the program's name and the item's name from the vault, and the **whole** request from the saved bytes. Mark the reason clearly as the program's own words. An agent may have been tricked into writing it.
- Show the address so that nobody can overlook its host name. Make characters that can't be seen visible. If the request doesn't fit on the screen, the yes comes after the end of it.
- Yes and no are equally easy. No "always allow" button: that is a rule, and belongs in the settings.
- Ask for the device's unlock again before a yes for a request that can't be undone.
- At setup, explain [who can answer in a shared vault](../format/protocols/approvals.md#who-can-answer-in-a-shared-vault). Suggested wording is “Anyone who can save in this vault can approve or decline this agent’s requests, including the host. Read-only members cannot answer.”
- Keep the agent limited to submitting a question and checking its status. Do not offer an approval tool. Administrative roles do not select who can answer service requests.

## 4. The MCP server

It's a service like any other, and offers its requests to the agent as tools. [examples/mcp_server.mjs](../examples/mcp_server.mjs) speaks revision 2026-07-28 of MCP over standard input and output, and the older ones that start with `initialize`. Check the current revision at modelcontextprotocol.io before you build your own.

| Tool | What it does |
|---|---|
| `web_request` | Sends one request. If it needs a yes, it asks and gives back `question` and `state`. |
| `web_request_result` | Looks once at a question. After a yes, it sends exactly the request that the person saw. |

- **No tool gives out a secret**, not even for testing. The MCP server never sends `get`, `data-key` or `login`.
- The agent names a login by a short name from the settings, never by its item ID.
- The MCP server keeps the request that was asked about. The agent can't change it after the yes.
- `denied`, `later` and `unclear` need different texts. After `unclear`, tell the agent not to send it again.
- Text in an answer comes from a website and may try to steer the agent. Say so in the description. That doesn't stop it: the rules and the person do.

To set it up, call `fromCode` in [service_client.mjs](../examples/service_client.mjs) once with the service code, and write `id` and `key` (base64) into a file that only this account can read. Then write the settings file shown at the top of the example. Let the person add the server to their agent themselves.

```sh
node scripts/test-mcp.mjs -- node examples/mcp_server.mjs
node scripts/test-mcp.mjs -- <your program>
```

The tester adds one argument, the path of the settings file. The tools need the names above. It plays the agent and the host, so it needs neither a vault nor a website.

## Not covered by a test

- A real agent, a real MCP client and real websites. Try all three with a made-up account.
- The screen where the person says yes. Go through the list in part 3 by hand.
- Whether the agent's shell can reach the host's files. Try it: ask the agent to find the root.
- A website that sends the login back in a form that the host doesn't know.
