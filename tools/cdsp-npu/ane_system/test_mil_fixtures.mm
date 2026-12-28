// SPDX-License-Identifier: MIT
// Synthetic MIL fixtures for LOG-08: no Apple model data is used. Tests that
// parser failures preserve the function name and failing op/stage, that a
// minimal supported model still compiles, and that CPU reference errors carry
// function context.
#import <Foundation/Foundation.h>
#include "../../cdsp-npu/ane_bridge/X1EAneCore.hpp"
#include "../../cdsp-npu/ane_bridge/X1EAneCpuRef.hpp"
#include <cstdio>
#include <string>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

static bool writeText(NSString *path, NSString *text)
{
    return [text writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static NSString *makeDir(void)
{
    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"x1e-ane-mil-%d-%u", getpid(), arc4random()]];
    [[NSFileManager defaultManager] createDirectoryAtPath:base withIntermediateDirectories:YES attributes:nil error:nil];
    return base;
}

int main()
{
    @autoreleasepool {
        NSString *root = makeDir();
        NSFileManager *fm = [NSFileManager defaultManager];

        // 1) Minimal supported MIL with relu.
        NSString *okDir = [root stringByAppendingPathComponent:@"ok"];
        [fm createDirectoryAtPath:okDir withIntermediateDirectories:YES attributes:nil error:nil];
        writeText([okDir stringByAppendingPathComponent:@"model.mil"],
            @"program(1.3)\n"
             "[buildInfo = dict<string, string>({{\"coremlc-component-MIL\", \"3600.16.1\"}})]\n"
             "{\n"
             "    func main<ios18>(tensor<fp16, [1, 4]> x) {\n"
             "        tensor<fp16, [1, 4]> y = relu(x = x)[name = string(\"y\")];\n"
             "    } -> (y);\n"
             "}\n");
        auto okPlan = x1e_ane::compile_mil_from_url_impl([NSURL fileURLWithPath:[okDir stringByAppendingPathComponent:@"model.mil"]]);
        CHECK(okPlan != nullptr);
        if (okPlan) {
            if (!okPlan->supported)
                std::fprintf(stderr, "ok fixture failed: %s\n", okPlan->fail_reason.c_str());
            CHECK(okPlan->supported);
        }

        // 2) Multi-function H16G-style model with an unsupported op in the
        //    first function: failure must name function and op, not just a
        //    generic message.
        NSString *badDir = [root stringByAppendingPathComponent:@"badop"];
        [fm createDirectoryAtPath:badDir withIntermediateDirectories:YES attributes:nil error:nil];
        writeText([badDir stringByAppendingPathComponent:@"model.mil"],
            @"program(1.3)\n"
             "[buildInfo = dict<string, string>({{\"coremlc-component-MIL\", \"3600.16.1\"}})]\n"
             "{\n"
             "    func main_image_ane<ios18>(tensor<fp16, [1, 4]> x) {\n"
             "        tensor<fp16, [1, 4]> y = definitely_not_an_op(x = x)[name = string(\"y\")];\n"
             "    } -> (y);\n"
             "    func main_video_ane<ios18>(tensor<fp16, [1, 4]> x) {\n"
             "        tensor<fp16, [1, 4]> y = relu(x = x)[name = string(\"y\")];\n"
             "    } -> (y);\n"
             "}\n");
        auto badPlan = x1e_ane::compile_mil_from_url_impl([NSURL fileURLWithPath:[badDir stringByAppendingPathComponent:@"model.mil"]]);
        CHECK(badPlan != nullptr && !badPlan->supported);
        if (badPlan) {
            CHECK(badPlan->fail_reason.find("func main_image_ane<ios18>") != std::string::npos);
            CHECK(badPlan->fail_reason.find("unsupported op: definitely_not_an_op") != std::string::npos);
        }

        // 3) constexpr_lut_to_dense without the required const operand must
        //    identify the function and op/stage.
        NSString *lutDir = [root stringByAppendingPathComponent:@"lut"];
        [fm createDirectoryAtPath:lutDir withIntermediateDirectories:YES attributes:nil error:nil];
        writeText([lutDir stringByAppendingPathComponent:@"model.mil"],
            @"program(1.3)\n"
             "{\n"
             "    func main_image_ane<ios18>(tensor<fp16, [1, 4]> x) {\n"
             "        tensor<fp16, [1, 4]> y = constexpr_lut_to_dense(lut = x, indices = x)[name = string(\"y\")];\n"
             "    } -> (y);\n"
             "}\n");
        auto lutPlan = x1e_ane::compile_mil_from_url_impl([NSURL fileURLWithPath:[lutDir stringByAppendingPathComponent:@"model.mil"]]);
        CHECK(lutPlan != nullptr && !lutPlan->supported);
        if (lutPlan) {
            if (lutPlan->fail_reason.find("func main_image_ane<ios18>") == std::string::npos)
                std::fprintf(stderr, "lut fail_reason=%s\n", lutPlan->fail_reason.c_str());
            CHECK(lutPlan->fail_reason.find("func main_image_ane<ios18>") != std::string::npos);
            CHECK(lutPlan->fail_reason.find("constexpr_lut_to_dense") != std::string::npos);
        }

        // 4) Missing .mil -> clear stage message.
        NSString *emptyDir = [root stringByAppendingPathComponent:@"empty"];
        [fm createDirectoryAtPath:emptyDir withIntermediateDirectories:YES attributes:nil error:nil];
        auto emptyPlan = x1e_ane::compile_mil_from_url_impl([NSURL fileURLWithPath:[emptyDir stringByAppendingPathComponent:@"model.mil"]]);
        CHECK(emptyPlan != nullptr && !emptyPlan->supported);
        if (emptyPlan) CHECK(emptyPlan->fail_reason == "no .mil file found");

        // 5) CPU reference compile of the minimal model succeeds and a
        //    malformed CPU MIL carries function context.
        auto cpuOk = x1e_ane::compile_cpu_mil_from_url(
            [NSURL fileURLWithPath:[okDir stringByAppendingPathComponent:@"model.mil"]]);
        CHECK(cpuOk && cpuOk->valid);
        auto cpuBad = x1e_ane::compile_cpu_mil_from_url(
            [NSURL fileURLWithPath:[lutDir stringByAppendingPathComponent:@"model.mil"]]);
        CHECK(cpuBad != nullptr);
        if (cpuBad) {
            if (cpuBad->fail_reason.find("cpu ref func main_image_ane<ios18>") == std::string::npos)
                std::fprintf(stderr, "cpu fail_reason=%s\n", cpuBad->fail_reason.c_str());
            CHECK(cpuBad->fail_reason.find("cpu ref func main_image_ane<ios18>") != std::string::npos);
            CHECK(cpuBad->fail_reason.find("constexpr_lut_to_dense") != std::string::npos);
        }

        [fm removeItemAtPath:root error:nil];
        if (failures) {
            std::fprintf(stderr, "%d check(s) failed\n", failures);
            return 1;
        }
        std::printf("synthetic MIL fixtures: OK\n");
        return 0;
    }
}
