# letmejer

Split a 24-word BIP39 seed phrase into `p` Shamir shares so that any `p/2+1` of them recover the original phrase, in order. Fewer shares reveal nothing about it.

Each share is a label plus 24 BIP39 words, for example `3/7 coin solid invite ...`. The words carry their own checksum, so typos are caught at recovery time.

## Build

```sh
go build -o letmejer .
go test ./...
```

## Split

```sh
./letmejer split          # p = 7, any 4 shares recover
./letmejer split -p 5     # any odd p from 3 to 255
```

Type the 24 words and press Enter. It prints one line per person. The phrase is rejected if a word isn't in the BIP39 list or the checksum fails.

## Recover

```sh
./letmejer recover
```

Enter the shares of any `p/2+1` people, one per line, each as `x/p` followed by its 24 words. It prints the original 24 words after the last required share.

## Safety

- Run it on an offline machine and clear the terminal afterwards, because words and shares stay in scrollback.
- Secrets are read from stdin, never from arguments, so they stay out of shell history.
- Keep the `x/p` label with each share. Without it, the share is useless.
- Shares look like normal seed phrases. Label them as shares so nobody uses one as a wallet.
- Before handing out shares, test recovery from a few different groups and compare with the original phrase.
- Keep a copy of this tool (source or binary) offline, so recovery doesn't depend on downloading it.
- A BIP39 passphrase ("25th word") is not covered. Store it separately.
- Never commit real phrases or shares to this repo.

The Shamir implementation (GF(2^8)) is small and tested, but it has not been audited. Use at your own risk.
