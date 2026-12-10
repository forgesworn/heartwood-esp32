module signer_interlock_properties (
    input wire rails_good,
    input wire attempt_window,
    input wire attempt_start,
    input wire configuration_done,
    input wire normal_mode,
    input wire verified_pulse
);
    wire attempt_ok;
    wire signer_enable;

    signer_interlock dut (.*);

    reg history_valid = 1'b0;
    always @($global_clock) begin
        history_valid <= 1'b1;

        if (!rails_good || !attempt_window)
            assert (!attempt_ok);
        if (!attempt_ok || !configuration_done || !normal_mode)
            assert (!signer_enable);

        if (history_valid) begin
            // A level held high through a fault cannot re-arm either latch.
            if (!$past(attempt_ok) && !(attempt_start && !$past(attempt_start)))
                assert (!attempt_ok);
            if (!$past(signer_enable) && !(verified_pulse && !$past(verified_pulse)))
                assert (!signer_enable);
        end
    end
endmodule
