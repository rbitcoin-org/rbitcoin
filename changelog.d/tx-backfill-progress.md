Fixed

- **tx.head backfill reports the open batch on the last create.** A pass over creates the head does not hold yet names those rows while they are still batched, and the next pass names the same create with nothing new inserted.
