# Logins

A login is [item kind 1](../core/objects.md#item). Its name lives in the book. The item holds its destinations and values. A current user name uses state 2 and type 2. A current password uses state 2 and type 1. Match destinations by exact ASCII host.

For example, the synthetic **Example bank** item has destination `bank.example`. Renaming it changes its book entry. Editing its password also writes a new item version and raises its security revision. Both changes use the [ordinary save](../core/storage.md#register).

For browser filling, follow the [app checks](../protocols/connect.md#what-the-app-checks) and [helper checks](../protocols/connect.md#what-the-helper-must-do), including approval in the app and checking the document again before filling. For a service request, apply [permissions](permissions.md) and the [secret retrieval rules](secrets.md). Never send a one-time code seed with a login.

[One-time codes](one-time-codes.md) · [Passkeys](passkeys.md) · [Features](README.md)
