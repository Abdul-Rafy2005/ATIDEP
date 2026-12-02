export function getVerdictStyle(verdict: string): string {
  switch (verdict) {
    case 'PASS':
      return 'bg-pass-muted text-pass border-pass-edge';
    case 'TOO_NARROW':
      return 'bg-narrow-muted text-narrow border-narrow-edge';
    case 'NOISY':
      return 'bg-noisy-muted text-noisy border-noisy-edge';
    case 'SYNTAX_ERROR':
    case 'MISSED_SHOWN':
    case 'ERROR':
      return 'bg-critical-muted text-critical border-critical-edge';
    default:
      return 'bg-panel-inset text-fg-muted border-edge';
  }
}

export function getVerdictAccent(verdict: string): string {
  switch (verdict) {
    case 'PASS': return 'border-l-pass';
    case 'TOO_NARROW': return 'border-l-narrow';
    case 'NOISY': return 'border-l-noisy';
    case 'SYNTAX_ERROR':
    case 'MISSED_SHOWN':
    case 'ERROR': return 'border-l-critical';
    default: return 'border-l-edge-hover';
  }
}

export function getRoleBadgeStyle(role: string): string {
  switch (role) {
    case 'primary':
      return 'bg-brand-muted text-brand border-brand-edge';
    case 'baseline':
      return 'bg-panel-inset text-fg-secondary border-edge';
    default:
      return 'bg-panel-inset text-fg-muted border-edge';
  }
}
