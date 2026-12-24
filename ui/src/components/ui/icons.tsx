import type { ReactNode, SVGProps } from 'react';
import { cx } from './cx';

export interface IconProps extends Omit<SVGProps<SVGSVGElement>, 'children'> {
  /** Width and height in px. Default 20. */
  size?: number | string;
  /**
   * Accessible name. Give one only when the icon carries meaning on its own
   * (no visible text next to it); otherwise the icon is hidden from assistive tech.
   */
  label?: string;
}

// 24×24 line icons: 1.75 stroke, round caps and joins, colour from currentColor.
function createIcon(displayName: string, body: ReactNode) {
  function Icon({ size = 20, label, className, ...rest }: IconProps) {
    return (
      <svg
        xmlns="http://www.w3.org/2000/svg"
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth={1.75}
        strokeLinecap="round"
        strokeLinejoin="round"
        focusable="false"
        {...(label ? { role: 'img', 'aria-label': label } : { 'aria-hidden': true })}
        className={cx('shrink-0', className)}
        {...rest}
      >
        {body}
      </svg>
    );
  }
  Icon.displayName = displayName;
  return Icon;
}

export const IconGrid = createIcon(
  'IconGrid',
  <>
    <rect x="3.5" y="3.5" width="7" height="7" rx="1.5" />
    <rect x="13.5" y="3.5" width="7" height="7" rx="1.5" />
    <rect x="3.5" y="13.5" width="7" height="7" rx="1.5" />
    <rect x="13.5" y="13.5" width="7" height="7" rx="1.5" />
  </>,
);
export const IconServer = createIcon(
  'IconServer',
  <>
    <rect x="3" y="4" width="18" height="7" rx="2" />
    <rect x="3" y="13" width="18" height="7" rx="2" />
    <path d="M7 7.5h.01M7 16.5h.01" />
  </>,
);
export const IconRedirect = createIcon(
  'IconRedirect',
  <>
    <path d="M15 14l5-5-5-5" />
    <path d="M4 20v-7a4 4 0 0 1 4-4h12" />
  </>,
);
export const IconShield = createIcon(
  'IconShield',
  <>
    <path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6l8-3z" />
    <path d="M9 12l2 2 4-4" />
  </>,
);
export const IconAccess = createIcon(
  'IconAccess',
  <>
    <circle cx="9" cy="8" r="3.5" />
    <path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6" />
    <path d="M16 11l2 2 4-4" />
  </>,
);
export const IconCert = createIcon(
  'IconCert',
  <>
    <circle cx="12" cy="9" r="5" />
    <path d="M9 13.5L8 21l4-2 4 2-1-7.5" />
  </>,
);
export const IconLogs = createIcon('IconLogs', <path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01" />);
export const IconSettings = createIcon(
  'IconSettings',
  <>
    <path d="M4 6h8M16 6h4M4 12h2M10 12h10M4 18h10M18 18h2" />
    <circle cx="14" cy="6" r="2" />
    <circle cx="8" cy="12" r="2" />
    <circle cx="16" cy="18" r="2" />
  </>,
);
export const IconSearch = createIcon(
  'IconSearch',
  <>
    <circle cx="11" cy="11" r="6.5" />
    <path d="M20 20l-4-4" />
  </>,
);
export const IconPlus = createIcon('IconPlus', <path d="M12 5v14M5 12h14" />);
export const IconRefresh = createIcon(
  'IconRefresh',
  <>
    <path d="M20 11a8 8 0 0 0-14.5-4.5L4 8" />
    <path d="M4 4v4h4" />
    <path d="M4 13a8 8 0 0 0 14.5 4.5L20 16" />
    <path d="M20 20v-4h-4" />
  </>,
);
export const IconChevronDown = createIcon('IconChevronDown', <path d="M6 9l6 6 6-6" />);
export const IconChevronRight = createIcon('IconChevronRight', <path d="M9 6l6 6-6 6" />);
export const IconChevronLeft = createIcon('IconChevronLeft', <path d="M15 6l-6 6 6 6" />);
export const IconMore = createIcon('IconMore', <path d="M5 12h.01M12 12h.01M19 12h.01" strokeWidth={2.6} />);
export const IconEdit = createIcon(
  'IconEdit',
  <>
    <path d="M4 20h4L19 9l-4-4L4 16v4z" />
    <path d="M13.5 6.5l4 4" />
  </>,
);
export const IconStar = createIcon(
  'IconStar',
  <path d="M12 3.5l2.6 5.3 5.9.9-4.2 4.1 1 5.8L12 16.9 6.7 19.6l1-5.8L3.5 9.7l5.9-.9L12 3.5z" />,
);
export const IconX = createIcon('IconX', <path d="M6 6l12 12M18 6L6 18" />);
export const IconLock = createIcon(
  'IconLock',
  <>
    <rect x="5" y="11" width="14" height="9" rx="2" />
    <path d="M8 11V8a4 4 0 0 1 8 0v3" />
  </>,
);
// Not in the reference sprite: marks a link that opens in a new tab.
export const IconExternalLink = createIcon(
  'IconExternalLink',
  <path d="M14 4h6v6M20 4l-9 9M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4" />,
);
// Not in the reference sprite: the certificate row actions "view" and "download".
export const IconEye = createIcon(
  'IconEye',
  <>
    <path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z" />
    <circle cx="12" cy="12" r="3" />
  </>,
);
export const IconDownload = createIcon(
  'IconDownload',
  <>
    <path d="M12 4v11M7.5 10.5L12 15l4.5-4.5" />
    <path d="M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
  </>,
);
export const IconGlobe = createIcon(
  'IconGlobe',
  <>
    <circle cx="12" cy="12" r="9" />
    <path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z" />
  </>,
);
export const IconBan = createIcon(
  'IconBan',
  <>
    <circle cx="12" cy="12" r="9" />
    <path d="M5.6 5.6l12.8 12.8" />
  </>,
);
export const IconZap = createIcon('IconZap', <path d="M13 3L5 13.5h6L10 21l8-10.5h-6L13 3z" />);
export const IconSplit = createIcon('IconSplit', <path d="M4 12h6l4-6h6M10 12l4 6h6" />);
export const IconCode = createIcon('IconCode', <path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 6l-3 12" />);
export const IconCpu = createIcon(
  'IconCpu',
  <>
    <rect x="6" y="6" width="12" height="12" rx="2" />
    <path d="M10 2.5v3M14 2.5v3M10 18.5v3M14 18.5v3M2.5 10h3M2.5 14h3M18.5 10h3M18.5 14h3" />
  </>,
);
export const IconBox = createIcon(
  'IconBox',
  <>
    <path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z" />
    <path d="M4 7.5l8 4.5 8-4.5M12 12v9" />
  </>,
);
export const IconAlert = createIcon(
  'IconAlert',
  <>
    <path d="M12 4l9 16H3l9-16z" />
    <path d="M12 10v4M12 17h.01" />
  </>,
);
export const IconCopy = createIcon(
  'IconCopy',
  <>
    <rect x="9" y="9" width="11" height="11" rx="2" />
    <path d="M5 15V6a2 2 0 0 1 2-2h9" />
  </>,
);
export const IconTrash = createIcon(
  'IconTrash',
  <path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-12M9 7V4h6v3" />,
);
export const IconPulse = createIcon('IconPulse', <path d="M3 12h4l2.5-6 5 12 2.5-6h4" />);
export const IconSun = createIcon(
  'IconSun',
  <>
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
  </>,
);

// Not in the reference sprite; drawn on the same grid for the shared components.
export const IconMoon = createIcon('IconMoon', <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" />);
export const IconPalette = createIcon(
  'IconPalette',
  <>
    <path d="M12 3.5a8.5 8.5 0 1 0 0 17c1.2 0 1.9-.8 1.9-1.8 0-1.2-1-1.6-1-2.7 0-.9.7-1.5 1.7-1.5h2.1a3.8 3.8 0 0 0 3.8-3.9c0-4-3.8-7.1-8.5-7.1z" />
    <path d="M7.7 12h.01M9.8 8.3h.01M14.2 8.3h.01" />
  </>,
);
export const IconCheck = createIcon('IconCheck', <path d="M5 12.5l4.5 4.5L19 7.5" />);
export const IconInfo = createIcon(
  'IconInfo',
  <>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v5M12 8h.01" />
  </>,
);
export const IconCheckCircle = createIcon(
  'IconCheckCircle',
  <>
    <circle cx="12" cy="12" r="9" />
    <path d="M8.5 12.5l2.5 2.5 4.5-5" />
  </>,
);
// Shell: the mobile menu button and the sign-out action.
export const IconMenu = createIcon('IconMenu', <path d="M4 7h16M4 12h16M4 17h16" />);
export const IconLogOut = createIcon(
  'IconLogOut',
  <>
    <path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4" />
    <path d="M10 16l-4-4 4-4M6 12h10" />
  </>,
);
