/**
 * The dialog shell every page opens its forms in - the same card the network
 * scan dialog draws: a titled header with a close cross, a scrolling body, and
 * a footer holding the actions.
 *
 * Give it an onSubmit and the card is a <form>, so Enter submits; the caller
 * still calls preventDefault in its own handler. Pass footer as the action
 * buttons; use the ngc- classes from ModalTheme.css for the fields inside.
 */
import { t } from "../../i18n";
import "../../assets/ModalTheme.css";

export default function Modal({ title, onClose, onSubmit, footer, width = "560px", children }) {
    const Card = onSubmit ? "form" : "div";
    return (
        <div className="ngc-modal-overlay" onClick={onClose}>
            <Card
                className="ngc-modal"
                style={{ width: `min(${width}, 100%)` }}
                onClick={(event) => event.stopPropagation()}
                onSubmit={onSubmit}
                role="dialog"
                aria-modal="true"
                aria-label={title}
            >
                <div className="ngc-modal-header">
                    <h2>{title}</h2>
                    <button type="button" className="ngc-modal-close" onClick={onClose} aria-label={t("Close")}>
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                            <path d="M18 6L6 18M6 6l12 12" />
                        </svg>
                    </button>
                </div>

                <div className="ngc-modal-body">{children}</div>

                {footer && <div className="ngc-modal-footer">{footer}</div>}
            </Card>
        </div>
    );
}
