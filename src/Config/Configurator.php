<?php

declare(strict_types=1);

namespace F16inkin\ORB\Auth\Config;

use F16inkin\ORB\Engine\Exceptions\UnknownPropertyException;

class Configurator
{
    private ?string $keyStorage = null;
    private ?string $secretKey = null;
    private ?string $algorithm = null; //
    private ?string $permittedChars = null;
    private ?string $jwtHeaderAlgorithm = null;
    private ?array $jwtPayload = null;
    private ?array $passwordHashParams = null;
    private ?array $refreshParams = null;

    public function __construct(private string $folder, private string $file = 'auth', private bool $hard = false){
        //$file = $_SERVER['DOCUMENT_ROOT'].'/'.$folder.'/'.$file.'.php';
        $file = $folder.'/'.$file.'.php';
        if (file_exists($file)){
            $configs = require $file;
            $this->keyStorage =  $configs['keysStorage'];
            $this->secretKey = $configs['secretKey'];
            $this->permittedChars = $configs['permittedChars'];
            $this->jwtHeaderAlgorithm = $configs['jwtHeaderAlgorithm'];
            $this->jwtPayload = $configs['jwtPayload'];
            $this->passwordHashParams = $configs['passwordHashParams'];
            $this->refreshParams = $configs['refreshParams'];
        }
    }

    /**
     * @param $name
     * @return mixed
     * @throws UnknownPropertyException
     */
    public function __get($name){
        if (property_exists($this, $property = $name)){
            return $this->$property;
        }
        throw new UnknownPropertyException("Свойство ".$property." не найдено в классе ".get_class($this));
    }

    /**
     * @param $name
     * @param $value
     * @return void
     * @throws UnknownPropertyException
     */
    public function __set($name, $value){
        if (property_exists($this, $property = ($name))){
            $this->$property = $value;
        }else{
            throw new UnknownPropertyException("Свойство ".$property." не найдено в классе ".get_class($this));
        }
    }

}