# Asset references in Neurai Core

An asset can reference an IPFS object or, when asset messaging is active, a
transaction. The node records the reference. The issuer is responsible for
keeping the file available on IPFS.

## Check an existing asset

Run `neurai-cli getassetdata "ASSET_NAME"` on the network where the asset was
issued. Add `-testnet` before the command for testnet.

| Result | Meaning |
| --- | --- |
| `ipfs_hash` | The current root CID, displayed as CIDv0 (`Qm…`). |
| `txid` | A transaction reference. Verbose `listassets` calls this field `txid_hash`. |
| `has_ipfs: 0` | No reference is attached. |

The historical `has_ipfs` flag is 1 for both kinds of reference. Check for
`ipfs_hash` before constructing a gateway link.

In Neurai-Qt, select the asset or use **Open IPFS in Browser**. Choose a URL
and confirm. If retrieval fails, reopen the dialog and choose another gateway.
**Copy Hash** also works for transaction references. A failure at one gateway
does not establish that the object is missing from IPFS.

The **IPFS Viewer URL** display setting accepts HTTP or HTTPS templates separated
by `|`. Put one `%s` in the path or query of each URL, for example
`http://127.0.0.1:8080/ipfs/%s`. An empty setting disables browsing. Only the
chosen link is opened in the external browser. The gateway can see the CID and
the browser's network address. Neither the wallet nor the daemon probes, pins
or uploads the object.

## Attach a reference

Both Qt and the RPCs accept a bare CID or `ipfs://CID`. The on-chain format
supports CIDv0 and equivalent lowercase base32 CIDv1 values with DAG-PB and
a 32-byte SHA2-256 digest. Both forms produce the same bytes. A raw CID
(`bafk…`), a gateway URL, or a path such as `ipfs://CID/image.png` cannot be
stored as that reference. Use the compatible root CID of the intended file.
A transaction reference must be 64 hexadecimal digits without a URI prefix.

For example, on regtest with active assets and a funded wallet, the following
commands issue an asset referencing the IPFS object for `hello world` followed
by a newline, mine a block and read back its CID.

```sh
neurai-cli -regtest -named issue asset_name=DEMOIPFS qty=1 has_ipfs=true ipfs_hash=QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o
neurai-cli -regtest generate 1
neurai-cli -regtest getassetdata DEMOIPFS
```

In Qt, select **Add IPFS/Txid Hash** to attach the reference. To update a
reissuable asset, select **Change IPFS/Txid Hash** or pass `new_ipfs` to
`reissue`. Leaving that option unchecked or omitting the parameter keeps
the current reference. A successful transaction confirms the reference,
without checking that the object can be retrieved.
