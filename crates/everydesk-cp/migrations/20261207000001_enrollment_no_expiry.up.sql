-- Cadastro de dispositivo sem validade (T-213): o token vale até ser usado ou revogado, a menos que o
-- administrador defina um prazo. O nome dado no cadastro acompanha o dispositivo na lista.
ALTER TABLE enrollment_tokens ALTER COLUMN expires_at DROP NOT NULL;
ALTER TABLE enrollment_tokens ADD COLUMN label text CHECK (length(label) BETWEEN 1 AND 120);
ALTER TABLE devices ADD COLUMN label text CHECK (length(label) BETWEEN 1 AND 120);
