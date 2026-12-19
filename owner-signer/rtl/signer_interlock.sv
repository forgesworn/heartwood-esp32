// Reference logic for the circuit outside the FPGA, powered independently
// of the rails it monitors. The supervisor supplies both clock edges.
module signer_interlock (
    input  wire rails_good,
    input  wire attempt_window,
    input  wire attempt_start,
    input  wire configuration_done,
    input  wire normal_mode,
    input  wire verified_pulse,
    output wire attempt_ok,
    output wire signer_enable
);
    wire attempt_clear_n = rails_good && attempt_window;
    reg attempt_latched;

    // A recovered rail cannot resurrect an interrupted transfer.
    always @(posedge attempt_start or negedge attempt_clear_n) begin
        if (!attempt_clear_n)
            attempt_latched <= 1'b0;
        else
            attempt_latched <= 1'b1;
    end

    assign attempt_ok = attempt_clear_n && attempt_latched;

    wire signing_clear_n = attempt_ok && configuration_done && normal_mode;
    reg signing_latched;

    always @(posedge verified_pulse or negedge signing_clear_n) begin
        if (!signing_clear_n)
            signing_latched <= 1'b0;
        else
            signing_latched <= 1'b1;
    end

    assign signer_enable = signing_clear_n && signing_latched;
endmodule
