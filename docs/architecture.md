# Architecture

[Repository structure](../README.md#repository-structure)

OpenRemediate reads Python source from a local checkout or a pinned public Git revision. Static analysis and local model review produce findings with source locations. The selected finding provides context for a patch proposal. Validation checks the patch in disposable checkouts and records evidence that a reviewer can replay before publishing.

<img width="2160" height="1230" alt="OpenRemediate workflow from source review to verified repair" src="https://github.com/user-attachments/assets/096d9c82-c9fd-42c9-9199-05d46c18b232" />
