/**
 * Tests: the shared dialog frame is the one the scan dialog draws - a titled
 * header with a close cross, a body, and a footer of actions - and a card with
 * an onSubmit is a form, so Enter in a field submits it.
 */
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import Modal from "./Modal.jsx";

describe("the shared dialog", () => {
    it("shows the title, the body and the footer actions, and closes from the cross", () => {
        const onClose = vi.fn();
        render(
            <Modal title="Add a network" onClose={onClose} footer={<button type="button">Save</button>}>
                <p>the body</p>
            </Modal>
        );

        expect(screen.getByRole("dialog", { name: "Add a network" })).toBeTruthy();
        expect(screen.getByText("the body")).toBeTruthy();
        expect(screen.getByRole("button", { name: "Save" })).toBeTruthy();

        fireEvent.click(screen.getByRole("button", { name: "Close" }));
        expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("closes from the backdrop but not from a click inside the card", () => {
        const onClose = vi.fn();
        const { container } = render(
            <Modal title="Add a network" onClose={onClose}>
                <p>the body</p>
            </Modal>
        );

        fireEvent.click(screen.getByText("the body"));
        expect(onClose).not.toHaveBeenCalled();

        fireEvent.click(container.querySelector(".ngc-modal-overlay"));
        expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("is a form when it has an onSubmit, so Enter submits", () => {
        const onSubmit = vi.fn((event) => event.preventDefault());
        render(
            <Modal title="Add a network" onClose={() => {}} onSubmit={onSubmit}
                   footer={<button type="submit">Save</button>}>
                <input aria-label="Name" />
            </Modal>
        );

        fireEvent.submit(screen.getByRole("dialog"));
        expect(onSubmit).toHaveBeenCalledTimes(1);
    });

    it("is a plain card when there is nothing to submit", () => {
        render(
            <Modal title="Details" onClose={() => {}}>
                <p>read only</p>
            </Modal>
        );

        expect(screen.getByRole("dialog").tagName).toBe("DIV");
    });
});
