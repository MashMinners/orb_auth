<?php

declare(strict_types=1);

namespace F16inkin\ORB\Auth\Account;

use F16inkin\ORB\Engine\Exceptions\UnknownPropertyException;

class Account implements \JsonSerializable
{
    private ?string $id = null;
    private ?string $userName = null;
    private ?string $passwordHash = null;
    private ?string $secretKey = null;
    private ?string $createDate = null;
    private ?string $updateDate = null;

    public function __get($name){
        if (property_exists($this, $property = $name)){
            return $this->$property;
        }
        throw new UnknownPropertyException("Свойство ".$property." не найдено в классе ".get_class($this));
    }

    public function __set($name, $value){
        if (property_exists($this, $property = ($name))){
            $this->$property = $value;
        }else{
            throw new UnknownPropertyException("Свойство ".$property." не найдено в классе ".get_class($this));
        }
    }

    /**
     * Парольный хэш и секретный ключ намеренно не сериализуются,
     * чтобы не попадать в тело ответа (StructuredResponse) и логи
     * @return array
     */
    public function jsonSerialize(): array
    {
        return [
            'Id' => $this->id,
            'UserName' => $this->userName,
            'CreateDate' => $this->createDate,
            'UpdateDate' => $this->updateDate
        ];
    }

}