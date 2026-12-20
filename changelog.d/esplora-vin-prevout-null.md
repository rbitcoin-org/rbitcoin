Changed

- **Esplora tx JSON: every `vin` object carries `prevout`.** A coinbase input
  and an input whose spent output is not known answer `"prevout": null`
  instead of leaving the key out, as electrs serializes it.
