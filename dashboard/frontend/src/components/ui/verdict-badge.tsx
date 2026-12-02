import { cn } from 'cn';
import { getVerdictStyle } from './verdict-style';

interface VerdictBadgeProps {
  verdict: string;
  className?: string;
}

export function VerdictBadge({ verdict, className }: VerdictBadgeProps) {
  return (
    <span className={cn(
      'inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold border',
      getVerdictStyle(verdict),
      className
    )}>
      {verdict}
    </span>
  );
}
