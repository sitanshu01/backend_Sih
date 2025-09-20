import prisma from "@/db";
import { RoleName } from "./generated/enums";

async function main() {
  const roles = [RoleName.DOCTOR, RoleName.PATIENT, RoleName.CARETAKER, RoleName.ADMIN, RoleName.NURSE];
  for (const role of roles) {
    await prisma.role.upsert({
      where: { name: role },
      update: {},
      create: { name: role },
    });
  }
    console.log("Roles updates.");
}

main()
  .then(async () => {
    await prisma.$disconnect();
  })
  .catch(async (e) => {
    console.error(e);
    await prisma.$disconnect();
    process.exit(1);
});