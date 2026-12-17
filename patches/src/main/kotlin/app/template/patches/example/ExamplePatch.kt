package app.template.patches.example

import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.patch.bytecodePatch
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction

@Suppress("unused")
val enableNonColorOSPatch = bytecodePatch(
    name = "Enable non-ColorOS ROM support",
    description = "Allows OnePlus IR Remote to run on non-ColorOS/OxygenOS devices."
) {
    compatibleWith("com.oplus.consumerIRApp")

    execute {
        // 1. تجاوز فحص إصدار واجهة ColorOS (COUIVersionUtil)
        classes.firstOrNull { classDef ->
            classDef.methods.any { method ->
                method.implementation?.instructions?.any {
                    it.toString().contains("getOSVersionCode failed")
                } == true
            }
        }?.let { versionClass ->
            versionClass.methods.firstOrNull { it.returnType == "Z" && it.parameters.isEmpty() }?.addInstructions(
                0,
                """
                    const/4 v0, 0x1
                    return v0
                """
            )
            versionClass.methods.firstOrNull { it.returnType == "I" && it.parameters.isEmpty() }?.addInstructions(
                0,
                """
                    const/16 v0, 0x24
                    return v0
                """
            )
        }

        // 2. إصلاح مورد androidx.startup المفقود في AppInitializer
        classes.firstOrNull { it.type == "Landroidx/startup/AppInitializer;" }?.let { appInitClass ->
            appInitClass.methods.firstOrNull {
                it.name == "discoverAndInitialize" && it.parameterTypes.size == 1
            }?.let { method ->
                val instructions = method.implementation!!.instructions.toList()
                val moveResultIndex = instructions.indexOfFirst { it.opcode == Opcode.MOVE_RESULT_OBJECT }
                if (moveResultIndex != -1) {
                    val reg = (instructions[moveResultIndex] as OneRegisterInstruction).registerA
                    method.replaceInstruction(
                        moveResultIndex,
                        """const-string v$reg, "androidx.startup""""
                    )
                }
            }
        }

        // 3. تجاوز فحص النافذة المرنة (FlexibleWindowManager)
        classes.forEach { classDef ->
            classDef.methods.forEach { method ->
                val instructions = method.implementation?.instructions?.toList() ?: return@forEach
                instructions.forEachIndexed { index, insn ->
                    if (insn.toString().contains("Lcom/oplus/flexiblewindow/FlexibleWindowManager;->getFlexibleWindowState")) {
                        val moveResult = instructions.getOrNull(index + 1) as? OneRegisterInstruction
                        if (moveResult != null) {
                            method.replaceInstruction(index, "nop")
                            method.replaceInstruction(index + 1, "const/4 v${moveResult.registerA}, 0x0")
                        }
                    }
                }
            }
        }

        // 4. تجاوز معدل التحديث الديناميكي (DynamicFrameRateManager)
        classes.forEach { classDef ->
            classDef.methods.forEach { method ->
                val instructions = method.implementation?.instructions?.toList() ?: return@forEach
                instructions.forEachIndexed { index, insn ->
                    if (insn.toString().contains("Lcom/oplus/dynamicframerate/DynamicFrameRateManager;->")) {
                        val nextInsn = instructions.getOrNull(index + 1)
                        method.replaceInstruction(index, "nop")
                        if (nextInsn is OneRegisterInstruction && nextInsn.opcode.name.startsWith("MOVE_RESULT")) {
                            method.replaceInstruction(index + 1, "const/4 v${nextInsn.registerA}, 0x0")
                        }
                    }
                }
            }
        }

        // 5. تعطيل إضاءة أزرار أوبو (OplusView)
        classes.forEach { classDef ->
            classDef.methods.forEach { method ->
                val hasOplusView = method.implementation?.instructions?.any {
                    it.toString().contains("Lcom/oplus/view/OplusView;")
                } == true
                if (hasOplusView && method.returnType == "V") {
                    method.addInstructions(0, "return-void")
                }
            }
        }
    }
}
