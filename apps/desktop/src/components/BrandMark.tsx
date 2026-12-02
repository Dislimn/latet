import { BRAND } from '../brand';
import latetBustImg from '../assets/latet-bust.png';

export interface BrandMarkProps {
  size?: number;
  showWordmark?: boolean;
  showTagline?: boolean;
  wordmarkSize?: number;
}

export function BrandMark({
  size = 24,
  showWordmark = false,
  showTagline = false,
  wordmarkSize = 13,
}: BrandMarkProps) {
  return (
    <span className="sv-brand-lockup">
      <img
        src={latetBustImg}
        height={size}
        alt=""
        aria-hidden="true"
        draggable={false}
        className="sv-brand-bust sv-shrink-0"
        style={{ height: `${size}px` }}
      />
      {showWordmark && (
        <span className="sv-brand-copy">
          <span
            className="sv-wordmark"
            style={{
              letterSpacing: BRAND.wordmarkTracking,
              fontSize: `${wordmarkSize}px`,
            }}
          >
            {BRAND.name}
          </span>
          {showTagline && <span className="sv-tagline">{BRAND.tagline}</span>}
        </span>
      )}
    </span>
  );
}
