<script setup lang="ts">
const material = defineModel<{ certificate: string; privateKey: string }>({ required: true })
</script>

<template>
  <el-form-item label="PEM 证书链">
    <el-input v-model="material.certificate" aria-label="PEM 证书链" type="textarea" :rows="4" autocomplete="off" spellcheck="false" />
  </el-form-item>
  <el-form-item label="PEM 私钥">
    <el-input v-model="material.privateKey" aria-label="PEM 私钥" type="textarea" :rows="4" autocomplete="off" spellcheck="false" />
  </el-form-item>
</template>
