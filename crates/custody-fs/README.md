# Windows custody filesystem

Handle-relative Windows filesystem storage for public enrollment receipts (`receipt.bin`) and encrypted TPM custody blobs (`pending.bin`, `custody.bin`).

The store retains verified ancestor handles and opens known files relative to directory handles with `OBJ_DONT_REPARSE` and `FILE_OPEN_REPARSE_POINT`. It checks current-user ownership, protected current-user/SYSTEM DACLs, object types, hard links, and bounded file sizes. New creation is exclusive, existing opens never create or repair storage, and empty-directory removal never recurses.

This crate performs no TPM commands, key enrollment, seed restoration, or private cryptography. Authorized live Windows users and administrators remain outside its confidentiality boundary.
