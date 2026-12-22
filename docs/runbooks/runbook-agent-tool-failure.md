# Agent or tool failure

Applies to ToolFailing and SloBurnRateHigh for tools and agents.

Look up the execution in the MCP gateway by request id. Status unknown on a write means the tool may have acted: check the target system before anything is retried.

A quarantined tool changed its definition. Compare it with the reviewed digest and treat an unexplained change as a security event.

Mitigate: pause the agent with the approved action ops.pause_agent.

Verify: tool_failure_ratio returns to zero, then resume the agent.
