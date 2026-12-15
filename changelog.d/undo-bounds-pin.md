Fixed

- **A scripthash undo record refuses each page bound on its own.** One full record still rejects pages past that end. A zero target, an image at the end, or a target at the end is corrupt when the other page is inside the file.
