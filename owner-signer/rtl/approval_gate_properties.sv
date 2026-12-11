module approval_gate_properties (
    input wire         clk,
    input wire         reset,
    input wire         boot_verified,
    input wire         cancel,
    input wire         request_valid,
    input wire [255:0] request_digest,
    input wire         screen_valid,
    input wire [255:0] screen_digest,
    input wire         button_down
);
    wire         request_ready;
    wire         display_valid;
    wire [255:0] display_digest;
    wire         approval_valid;

    approval_gate dut (
        .clk(clk),
        .reset(reset),
        .boot_verified(boot_verified),
        .cancel(cancel),
        .request_valid(request_valid),
        .request_digest(request_digest),
        .request_ready(request_ready),
        .display_valid(display_valid),
        .display_digest(display_digest),
        .screen_valid(screen_valid),
        .screen_digest(screen_digest),
        .button_down(button_down),
        .approval_valid(approval_valid)
    );

    reg history_valid = 1'b0;
    wire disabled = reset || cancel || !boot_verified;
    wire reviewed = display_valid && screen_valid && display_digest == screen_digest;

    always @(posedge clk) begin
        history_valid <= 1'b1;
        if (disabled)
            assert (!request_ready && !display_valid && !approval_valid);
        if (approval_valid)
            assert (reviewed && button_down && !request_ready);

        if (history_valid) begin
            // A reset, cancellation or consumed approval clears the pending request.
            if ($past(disabled || approval_valid))
                assert (!display_valid);

            if (!disabled && $past(request_valid && request_ready))
                assert (display_valid && display_digest == $past(request_digest));

            // Incoming requests cannot replace a request already on the display.
            if (!disabled && $past(display_valid && !approval_valid))
                assert (display_valid && display_digest == $past(display_digest));

            if (approval_valid)
                assert ($past(reviewed && !button_down) && display_digest == $past(display_digest));

            if (reviewed && button_down && $past(reviewed && !button_down))
                assert (approval_valid);
        end else begin
            assert (!display_valid && !approval_valid);
        end
    end
endmodule
