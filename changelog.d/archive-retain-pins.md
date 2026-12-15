Fixed

- **Archive retain tests pin a kept fk that sits past the packed or pin rows.**
  The packed row is left behind when that index is past `packed`. The pin row is left behind when that index is past `batch_pin`.
