// The request input carries a digest calculated inside the trusted boundary.
// The display and debounced button are device-local signals.
module approval_gate (
    input  wire         clk,
    input  wire         reset,
    input  wire         boot_verified,
    input  wire         cancel,
    input  wire         request_valid,
    input  wire [255:0] request_digest,
    output wire         request_ready,
    output wire         display_valid,
    output reg  [255:0] display_digest,
    input  wire         screen_valid,
    input  wire [255:0] screen_digest,
    input  wire         button_down,
    output wire         approval_valid
);
    reg pending;
    reg released;

    wire enabled = boot_verified && !reset && !cancel;
    wire displayed = display_valid && screen_valid && screen_digest == display_digest;

    assign request_ready = enabled && !pending;
    assign display_valid = enabled && pending;
    // The signing controller samples approval_valid and display_digest together.
    assign approval_valid = displayed && released && button_down;

    always @(posedge clk) begin
        if (!enabled || approval_valid) begin
            pending <= 1'b0;
            released <= 1'b0;
            display_digest <= 256'b0;
        end else if (request_ready && request_valid) begin
            pending <= 1'b1;
            released <= 1'b0;
            display_digest <= request_digest;
        end else begin
            released <= displayed && !button_down;
        end
    end
endmodule
