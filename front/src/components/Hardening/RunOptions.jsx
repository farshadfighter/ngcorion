/**
 * The fields every hardening run carries: why it is happening, and how long the
 * device keeps the change reversible.
 *
 * The backup checkbox this replaces was the problem, not the solution: it was
 * off by default, and a backup cannot be restored without the access the change
 * may have just taken away. The configuration is now always saved first, and the
 * run is wrapped in the device's own rollback, so what the operator chooses is
 * the name of the run and the revert window, not whether to have a way back.
 */
import React from 'react';
import { t } from "../../i18n";

export const DEFAULT_REVERT_MINUTES = 10;
export const MIN_REVERT_MINUTES = 5;
export const MAX_REVERT_MINUTES = 120;

const RunOptions = ({ reason, onReason, minutes, onMinutes, style,
                      needsAcknowledgement = false, acknowledged = false, onAcknowledged }) => (
    <div
        style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '12px',
            marginTop: '16px',
            padding: '12px 14px',
            background: '#f8f9fb',
            border: '1px solid #e8edf5',
            borderRadius: '8px',
            ...style,
        }}
    >
        <label style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '13px' }}>
            <strong>{t("Why is this being applied?")}</strong>
            <input
                type="text"
                value={reason}
                maxLength={500}
                onChange={(e) => onReason(e.target.value)}
                placeholder={t("e.g. closing the findings of the last audit")}
                style={{ padding: '6px 10px', borderRadius: '6px', border: '1px solid #cbd5e1' }}
            />
        </label>
        <label style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '13px' }}>
            <strong>{t("Undo automatically after")}</strong>
            <input
                type="number"
                min={MIN_REVERT_MINUTES}
                max={MAX_REVERT_MINUTES}
                value={minutes}
                onChange={(e) => onMinutes(Number(e.target.value))}
                style={{ padding: '6px 10px', borderRadius: '6px', border: '1px solid #cbd5e1', width: '120px' }}
            />
            <span style={{ color: '#6b7280', fontSize: '12px' }}>
                {t("Minutes. Until NGCorion proves the change did not take the access away, the device keeps the old configuration.")}
            </span>
        </label>
        {needsAcknowledgement && (
            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '13px',
                            color: '#b45309' }}>
                <input
                    type="checkbox"
                    checked={acknowledged}
                    onChange={(e) => onAcknowledged?.(e.target.checked)}
                    style={{ marginTop: '2px' }}
                />
                <span>
                    <strong>{t("This device family has no automatic rollback.")}</strong>{" "}
                    {t("If the change takes the access away, nothing restores it on its own. I understand and want to run it.")}
                </span>
            </label>
        )}
    </div>
);

export default RunOptions;
