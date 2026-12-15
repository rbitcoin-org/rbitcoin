Fixed

- **A scripthash extent suffix is only the tail.** A create below a kept one is not a suffix. A higher fk that was never stored still is. Dropping a whole page stops when the predecessor page is empty.
