import test from "node:test";
import assert from "node:assert/strict";
import {enrollFirstNativeRepairChildAtGateway}
 from "../src/trusted-native-repair-child-gateway-bind.ts";
test("native repair binding refuses missing owner dependencies before any effect",async()=>{
 await assert.rejects(enrollFirstNativeRepairChildAtGateway({} as never),
  /NO-GO/);
});
