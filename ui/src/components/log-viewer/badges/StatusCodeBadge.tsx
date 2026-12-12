import { Badge, type BadgeTone } from '../../ui';

interface StatusCodeBadgeProps {
  code: number;
}

/** One tone per class: 2xx success, 4xx warning, 5xx danger, everything else neutral. */
function statusTone(code: number): BadgeTone {
  if (code >= 200 && code < 300) return 'success';
  if (code >= 400 && code < 500) return 'warning';
  if (code >= 500) return 'danger';
  return 'neutral';
}

export function StatusCodeBadge({ code }: StatusCodeBadgeProps) {
  return (
    <Badge tone={statusTone(code)} className="tabular-nums">
      {code}
    </Badge>
  );
}
