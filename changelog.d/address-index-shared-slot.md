Security

- **Two chosen scripts can no longer break the address index.** Anyone could make two scripts that share a slot in the index's sealed files and pay both. Every later build of the index then failed. On a node with a finished index, payments to the two could be lost, and one block of the index could be given to two other scripts. Where such scripts share a slot they now share one list, and each lookup keeps its own payments. Chain validation was never affected.
