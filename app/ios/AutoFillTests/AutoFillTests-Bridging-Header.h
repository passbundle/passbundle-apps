// The extension's calls into the core (AutoFill-Bridging-Header.h), and the
// one more the tests use to keep an account's key as the app keeps it for
// Face ID: its user key, while it's unlocked (free it with pb_free_secret).
#include "../AutoFill/AutoFill-Bridging-Header.h"

uint8_t *pb_user_key(const char *account, size_t *len);

// What another app on the phone hands over (Exchange.swift): the Credential
// Exchange Format's JSON, `len` bytes, read into an account: {"ok", ...}, what
// it holds, to save as an import, or the words to show. With no document,
// only whether the account can take one: unlocked, and signed in still. Free the answer with pb_free.
char *pb_import_exchange(const char *account, const uint8_t *document, size_t len);
char *pb_import_cancel(const char *account);
