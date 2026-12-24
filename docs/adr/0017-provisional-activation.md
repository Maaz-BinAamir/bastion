# Recover from unconfirmed policy changes

Offer provisional activation and enable it by default for high-risk changes. Require explicit confirmation after activation or restore the previous policy when the deadline passes. This provides a recovery path when preflight tests miss a connectivity problem.

Flag a change as high risk if it changes either directional default, removes administrative access, introduces a broad drop, significantly expands permission, overrides a failed assertion or changes the verdict for an active administrative connection. Show the reason in the preview.

Default the configurable confirmation window to 60 seconds from activation. Persist the last confirmed policy independently of the provisional copy. Restore it on timeout or enforcement service restart before resuming enforcement. Never restart the timer for an unconfirmed policy. Record the activation and outcome. Restoration cannot renew expired permissions.
