import { useState, useRef, useEffect, useLayoutEffect, type KeyboardEvent, type MouseEvent as ReactMouseEvent, type PointerEvent } from 'react'
import { createPortal } from 'react-dom'
import { useTranslation } from 'react-i18next'

interface HelpTipProps {
    /** Translation key for the content */
    contentKey?: string
    /** Direct content string (fallback if key not provided) */
    content?: string
    /** Translation namespace (default: 'proxyHost') */
    ns?: string
    /** Custom class for the trigger */
    className?: string
}

export function HelpTip({ contentKey, content, ns = 'proxyHost', className = '' }: HelpTipProps) {
    const { t } = useTranslation(ns)
    const { t: tc } = useTranslation('common')
    const [isOpen, setIsOpen] = useState(false)
    // Opened by a click, tap or key: stays open when the pointer leaves.
    const pinnedRef = useRef(false)
    const [position, setPosition] = useState<{ top: number; left: number; placement: 'top' | 'bottom' } | null>(null)
    const tooltipRef = useRef<HTMLDivElement>(null)
    const buttonRef = useRef<HTMLSpanElement>(null)
    // Timer for hover interactions
    const timerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)

    // Close on click outside
    useEffect(() => {
        function handleClickOutside(event: MouseEvent) {
            if (
                tooltipRef.current &&
                !tooltipRef.current.contains(event.target as Node) &&
                buttonRef.current &&
                !buttonRef.current.contains(event.target as Node)
            ) {
                pinnedRef.current = false
                setIsOpen(false)
            }
        }
        document.addEventListener('pointerdown', handleClickOutside)
        return () => document.removeEventListener('pointerdown', handleClickOutside)
    }, [])

    // Calculate position
    useLayoutEffect(() => {
        if (!isOpen || !buttonRef.current) {
            return
        }

        const updatePosition = () => {
            if (buttonRef.current) {
                const rect = buttonRef.current.getBoundingClientRect()
                const tooltipWidth = 256 // w-64 = 16rem = 256px
                const viewportWidth = window.innerWidth

                let left = rect.left + rect.width / 2

                // Basic boundary check to prevent horizontal scroll
                // If tooltip would go off the right edge (minus some padding)
                if (left + tooltipWidth / 2 > viewportWidth - 20) {
                    left = viewportWidth - tooltipWidth / 2 - 20
                }
                // If tooltip would go off the left edge
                if (left - tooltipWidth / 2 < 20) {
                    left = tooltipWidth / 2 + 20
                }

                // Vertical flip logic
                // Default is above. If not enough space (arbitrary 150px safety), flip to below
                const isTop = rect.top > 150

                setPosition({
                    top: isTop ? rect.top : rect.bottom,
                    left: left,
                    placement: isTop ? 'top' : 'bottom' // Add placement info
                })
            }
        }

        updatePosition()
        window.addEventListener('resize', updatePosition)
        window.addEventListener('scroll', updatePosition, true)

        return () => {
            window.removeEventListener('resize', updatePosition)
            window.removeEventListener('scroll', updatePosition, true)
        }
    }, [isOpen])

    // Hover previews the tip for a mouse only. A touch also sends pointerenter
    // right before its click, which used to open the tip and then toggle it shut.
    const handleMouseEnter = (e: PointerEvent) => {
        if (e.pointerType !== 'mouse') return
        if (timerRef.current) clearTimeout(timerRef.current)
        setIsOpen(true)
    }

    const handleMouseLeave = (e: PointerEvent) => {
        if (e.pointerType !== 'mouse' || pinnedRef.current) return
        timerRef.current = setTimeout(() => {
            setIsOpen(false)
        }, 100)
    }

    const toggle = () => {
        if (timerRef.current) clearTimeout(timerRef.current)
        const next = !pinnedRef.current
        pinnedRef.current = next
        setIsOpen(next)
    }

    const handleClick = (e: ReactMouseEvent) => {
        // Inside a <label> a click would also toggle the label's checkbox.
        e.preventDefault()
        e.stopPropagation()
        toggle()
    }

    const handleKeyDown = (e: KeyboardEvent) => {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault()
            e.stopPropagation()
            toggle()
        } else if (e.key === 'Escape' && isOpen) {
            e.stopPropagation()
            pinnedRef.current = false
            setIsOpen(false)
        }
    }

    const text = contentKey ? t(contentKey) : content

    if (!text) return null

    return (
        // A span, not a div: the tip sits inside labels and paragraphs.
        <span className="relative ms-1 inline-flex items-center align-middle">
            {/* Not a <button>: a read-only form disables its controls with a
                <fieldset disabled>, and help is information, not a control. */}
            <span
                ref={buttonRef}
                role="button"
                tabIndex={0}
                onClick={handleClick}
                onKeyDown={handleKeyDown}
                onPointerEnter={handleMouseEnter}
                onPointerLeave={handleMouseLeave}
                className={`inline-grid size-5 place-items-center rounded-full text-fg-subtle transition-[color] duration-150 ease-out hover:text-fg-muted ${className}`}
                aria-label={tc('labels.help')}
                aria-expanded={isOpen}
            >
                <svg
                    xmlns="http://www.w3.org/2000/svg"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth={1.75}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                    className="size-4"
                >
                    <circle cx="12" cy="12" r="9" />
                    <path d="M9.6 9.3a2.5 2.5 0 0 1 4.85.85c0 1.65-2.45 2.2-2.45 3.6" />
                    <path d="M12 17h.01" />
                </svg>
            </span>

            {isOpen && position && createPortal(
                <div
                    ref={tooltipRef}
                    className="fixed z-[99999] w-64 rounded-control bg-inverse px-3.5 py-3 text-caption text-on-inverse shadow-raised"
                    style={{
                        top: position.top,
                        left: position.left,
                        transform: position.placement === 'top'
                            ? 'translate(-50%, -100%) translateY(-8px)'
                            : 'translate(-50%, 0) translateY(8px)',
                        pointerEvents: 'auto'
                    }}
                    onPointerEnter={handleMouseEnter}
                    onPointerLeave={handleMouseLeave}
                    role="tooltip"
                >
                    {/* Arrow */}
                    <div
                        className={`absolute left-1/2 -translate-x-1/2 border-4 border-transparent ${position.placement === 'top'
                                ? 'top-full -mt-[1px] border-t-[var(--bg-inverse)]'
                                : 'bottom-full -mb-[1px] border-b-[var(--bg-inverse)]'
                            }`}
                    />

                    <div className="leading-relaxed whitespace-pre-line">
                        {text}
                    </div>
                </div>,
                document.body
            )}
        </span>
    )
}
