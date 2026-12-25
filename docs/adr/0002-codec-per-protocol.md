# One Codec per Protocol

Each **Protocol** is a single **Codec** object that owns parse/emit for every **Format** plus its `credentialKey`; adding a protocol means adding one file and registering it, with no edits scattered across format modules. The accepted criterion is "new protocol = one file".
