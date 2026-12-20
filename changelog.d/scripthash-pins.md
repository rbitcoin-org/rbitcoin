Fixed

- **Scripthash body flushes keep their place, and a free head that ends on the bump stays in range.** The next slab continues after the bytes just written. A class-0 free head whose slab ends on the alloc bump is still inside the body.
