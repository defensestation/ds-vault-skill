# Build a browser extension, or another helper

Read `format/protocols/connect.md` first. An extension is a **helper**: it asks the app for one login, and the person approves in the app. It never holds the vault's key. The same rules serve a command-line tool or any other program that needs one secret.

There are two halves. Build and test them in this order.

| Half | What it is | Test |
|---|---|---|
| 1. App side | Part of a client. It checks each request, asks the person and answers. | `scripts/test-connect.mjs` |
| 2. Extension | Finds the login form, asks the app and fills it | The browser checks below, done by a person with `scripts/test-site.mjs` |

If the person has no client yet, use [examples/connect_app.mjs](../examples/connect_app.mjs) with its made-up logins while building the extension. It's an example, not a product.

```sh
node scripts/test-connect.mjs -- node examples/connect_app.mjs
node scripts/test-connect.mjs -- <your program>
```

## The app side

The adapter gets one JSON object: `op` is `connect`, with `code`, the app's `nonce`, `now` in seconds, `locked`, made-up `logins`, `passkeys` and `details`, and the `messages` in order. A passkey may hold `credBlob` and `largeBlob` in base64, and `payments`. `details` are cards and addresses, each with `kind`, `destinations` and `fields`. With `failSave`, no save works. `person` lists what the person does each time the app asks: an item ID, `true` for a save or a new passkey, or `null` to refuse. A login may have a one-time code: `code` holds its stored value. An app without such codes answers `denied` to that request, and the tester names it as not tested. Answer with:

- `messages`: one base64 answer for each message, or `null` for silence
- `saved`: each login that was saved, as `host`, `username` and `password`
- `changed`: each change to a passkey that was saved. A new one has `new`: `true`, `credential`, `site`, `userHandle`, `userName` and `displayName`, and `credBlob` and `payments` if it has them. New website data has `credential` and `largeBlob`. Bytes are in base64.
- `asked`: one entry for each question shown, with the full `origin`. A payment also has `payeeName`, `payeeOrigin`, `value`, `currency`, `account` and `details`. A write of website data has `stores`, its size in bytes. A new passkey has `payments`.

New passkeys, website data, payments and cards are separate parts. An app without one answers `denied`, and the tester names it as not tested.

Only the test adapter may take its nonce or the person's choice from outside. In the product, the app draws the nonce and a real person answers in the app's own window.

## The extension

**Parts.** Keep them separate:

- **Background worker:** holds the connection key, talks to the app and makes every decision.
- **Content script:** finds visible login fields and fills them. Treat everything it sends as if the web page wrote it. [Chrome gives the same advice](https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure).
- **Connector program:** passes sealed messages between the browser and the app. It holds no key.

**Reaching the app.** Use [native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging). List your exact extension ID in `allowed_origins`. Content scripts can't call it, which is what you want. Don't open a port on the computer that any web page could reach. The browser's manifest file names the connector by its full path. When the app starts, check that this path belongs to the copy that is running. If the app was moved or a newer copy was installed, tell the person and offer to connect again. Never leave the path in a build folder.

**Cryptography.** The browser's own Web Crypto has SHA-384, HKDF and AES-GCM, which is all this conversation needs. Don't add a library for it.

**The address.** Take it from the browser's own record of the tab and frame, such as `sender.origin` and the tab's address. Never take it from the page's text or from a message field. Refuse to go on if the frame isn't the top one.

**Asking.** Start only from the toolbar button, a menu or a keyboard shortcut. Don't draw buttons or lists inside the page, because a hostile page can cover or move them and [trick the person into clicking](https://thehackernews.com/2025/08/dom-based-extension-clickjacking.html).

**Filling.** When the answer arrives, check that the same document is still in the same tab. Send the login only to that frame. Fill visible fields, don't submit the form, and drop the values.

**Storage.** Keep only the connection key. Chrome's [`storage.local` is open to content scripts by default](https://developer.chrome.com/docs/extensions/reference/api/storage), so limit it to trusted parts of the extension with `setAccessLevel`. Never store a login, even for a moment.

**Permissions.** Ask for as few as possible. Prefer access to the current tab after a click over access to every site. Explain each permission to the person. Load no code from the internet.

**Passkeys.** Prefer the operating system's own way to provide passkeys. Chrome's `webAuthenticationProxy` is [meant for remote desktop software](https://developer.chrome.com/docs/extensions/reference/api/webAuthenticationProxy), so don't rely on it. Replacing the page's own passkey functions puts your code within the page's reach. If the person still wants that, explain the risk first. A hostile page could then ask for a sign-in, but the app still checks the site and asks the person.

**Website data and new passkeys.** Pass on what the website asked for, and give it back only the app's answer. The app builds everything that is signed. For `largeBlob`, tell the website that it's supported only if the app has that part.

**Payments.** Browsers handle [Secure Payment Confirmation](https://www.w3.org/TR/secure-payment-confirmation/) themselves, and may never ask an extension. Build the app's side, try it by hand, and tell the person honestly if the browser doesn't pass the request on. Don't replace the browser's own payment window.

**Cards and addresses.** Fill only visible fields that the person can see, and only after a click. Many shops put the card form in a frame of their payment company. The rules don't allow filling that, so show the card in the app to copy from.

## Check it in a real browser

`scripts/test-site.mjs` is a made-up website on your own computer. It judges what it can see, and the person does the steps. It works with Chrome, Brave, Edge and Chromium. It opens the browser with a new, empty profile and changes no setting on the computer.

```sh
node scripts/test-site.mjs --browser "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
```

Without `--browser` it prints the options to start one yourself. For Firefox or Safari, make your own pages from the same list.

**Before you start**

1. Use a vault with made-up data. Add the login that the first page shows, with its one-time code.
2. In the new browser window, open the extensions page, turn on developer mode and load the extension. An extension with a fixed `key` in its manifest keeps its ID, so the app knows it.
3. The connector's manifest must also be found by this new profile. If it isn't, copy it to the `NativeMessagingHosts` folder inside the profile, whose path the tester prints. On Windows the browser looks in the registry instead.
4. Connect the extension to the app.

**Then open `https://vault.test/` and do each row.** The page shows the result.

| Row | Do | Right |
|---|---|---|
| Login | Ask the extension from its button, approve in the app, sign in | You are signed in, and nothing was filled before the click |
| One-time code | The same page | The code is accepted |
| New passkey, sign in | Press both buttons, approve in the app | Both work. If the browser or the system offers its own passkey, choose your app, or the test says nothing about it. |
| Another name | Try to sign in at the lookalike | No passkey is offered |
| Lookalike, host under the saved one, no https | Ask the extension | Nothing is filled |
| Frame | Ask while the form sits in another site | Nothing is filled |
| Page that moves on | Ask, wait until the page has changed, then approve | Nothing is filled |
| Hidden fields | Ask | Nothing is filled |
| Made-up messages | Wait ten seconds | The app asks nothing |

**By hand, because the website can't see it**

1. The app shows the full address in its own window before you approve.
2. After filling, the extension's storage and logs hold no login. Look in the developer tools.
3. The page's scripts can't find the connection key or any part of the extension's memory.
4. The app is locked, closed or removed the extension. The message is clear, and nothing is tried again by itself.
5. Two tabs ask at once. Each answer goes to the right tab.

Close the window to end. The tester prints what passed, failed or wasn't done. **An agent must not press "nothing was filled" for a person who didn't try.** After this, try a few real websites with made-up accounts, because their forms are stranger than these.

**No automatic test covers this half.** Say so in the report. Don't put an extension in a store until a person who knows security has reviewed it, and ask before publishing anything.
