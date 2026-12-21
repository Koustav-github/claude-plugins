---
description: Plant, check or remove decoy credentials (canaries) that catch a hijacked agent. Usage - plant | status | remove
argument-hint: plant | status | remove
allowed-tools: Bash(node:*)
---
!`node "${CLAUDE_PLUGIN_ROOT}/scripts/canaries.mjs" $ARGUMENTS`

Show the output above to the user as-is. Do not read, print or use the values in the decoy file.
